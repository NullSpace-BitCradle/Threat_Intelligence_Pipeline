#!/usr/bin/env python3
"""
Unified database management system
Combines all database update operations into a single, efficient manager
"""
import os
import io
import requests
import json
import csv
import time
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path
from zipfile import ZipFile
from typing import Callable, Dict, Any, List, Optional
from datetime import datetime

from tip.utils.config import get_config
from tip.utils.performance_optimizer import performance_timer
from tip.utils.error_handler import (
    log_operation, NetworkError, FileOperationError,
    get_logger, create_api_context
)
from tip.utils.atomic_io import (
    REFERENCE_DB_FLOOR, write_reference_db, count_records, count_groups, count_owasp,
)
from tip.core.change_log import BASELINE_RATIO
from tip.utils.http import download_timeout, fetch_stix_bundle, get_with_retry
from tip.core.kev_processor import KEVProcessor
from tip.core.vulnrichment_processor import VulnrichmentProcessor
from tip.core.apt_processor import APTProcessor, attributions_collapsed
from tip.core.epss_processor import EPSSProcessor
from tip.core.ctid_processor import CTIDProcessor, count_ctid
from tip.core.owasp_processor import owasp_mapping_from_cwe_xml
from tip.core.technique_revocation import build_revocation_map

config = get_config()
config.setup_logging()

CAPEC_CSV_MEMBER = "1000.csv"

# Per-database floors tighter than the default 50%. KEV only grows in normal
# operation, and the change log mutes removal events once it shrinks under
# BASELINE_RATIO; a feed that small is refused outright, so a bad KEV day
# fails the step instead of publishing a catalog with removals unreported.
SHRINK_FLOORS: Dict[str, float] = {'kev': BASELINE_RATIO}

# D3FEND per-technique requests: transient failures (connection, timeout, 429,
# 5xx) are retried this many times in total before the update fails.
D3FEND_ATTEMPTS = 3
D3FEND_BACKOFF_SECONDS = 2.0
D3FEND_ONTOLOGY_URL = 'https://d3fend.mitre.org/ontologies/d3fend.json'

class DatabaseManager:
    """Unified database management for all Threat Intelligence Pipeline databases"""
    
    def __init__(self):
        self.config = config
        self.logger = get_logger('database_manager')
        # One EPSS processor per manager: the bulk file is fetched once per
        # run and the CVE step reuses the same snapshot.
        self.epss_processor = EPSSProcessor()
        # Databases whose last update_database call wrote fresh upstream data.
        # A successful update is not always fresh: a processor can skip and
        # keep the existing file (returns None). freshness.json advances
        # only on these.
        self.fresh_writes: set[str] = set()
        # D3FEND ontology fragment -> canonical id (FileAnalysis -> D3-FA),
        # filled by _process_defend_data before any technique is read.
        self._d3fend_canonical_ids: Dict[str, str] = {}

        # Database configurations
        self.databases = {
            'capec': {
                'url': config.get('database.capec.url'),
                'file': config.get_database_path('capec'),
                'processor': self._process_capec_data
            },
            'cwe': {
                'url': config.get('database.cwe.url'),
                'file': config.get_database_path('cwe'),
                'processor': self._process_cwe_data
            },
            'owasp': {
                # MITRE's CWE-1344 view, read from the same CWE archive.
                'url': config.get('database.cwe.url'),
                'file': config.get_database_path('owasp'),
                'processor': self._process_owasp_data
            },
            'techniques': {
                # Sourced from the same always-latest ATT&CK STIX bundle as
                # groups (database.groups.url); the legacy per-domain XLSX
                # exports are version-pinned upstream and rot on release.
                'file': config.get_database_path('techniques'),
                'processor': self._process_techniques_data
            },
            'technique_revocations': {
                # Revoked and deprecated technique IDs mapped to their live
                # replacement, from the same STIX bundle (fetched once).
                'file': config.get_database_path('technique_revocations'),
                'processor': self._process_technique_revocations
            },
            'defend': {
                'file': config.get_database_path('defend'),
                'processor': self._process_defend_data
            },
            'kev': {
                'url': config.get('database.kev.url'),
                'file': config.get_database_path('kev'),
                'processor': self._update_kev_database
            },
            'vulnrichment': {
                'file': config.get_database_path('vulnrichment'),
                'processor': self._update_vulnrichment_database
            },
            'groups': {
                'url': config.get('database.groups.url'),
                'file': config.get_database_path('groups'),
                'processor': self._update_groups_database
            },
            'epss': {
                'url': config.get('database.epss.url'),
                'file': config.get_database_path('epss'),
                'processor': self._update_epss_database
            },
            'ctid': {
                'file': config.get_database_path('ctid'),
                'processor': self._update_ctid_database
            }
        }
    
    @performance_timer("download_file")
    def _download_file(self, url: str, filename: str) -> bool:
        """Download a file with error handling"""
        context = create_api_context("download_database", url)
        
        try:
            self.logger.info(f"Downloading {filename} from {url}")
            response = get_with_retry(url, timeout=download_timeout())
            response.raise_for_status()
            
            with open(filename, 'wb') as f:
                f.write(response.content)
            
            self.logger.info(f"Successfully downloaded {filename}")
            return True
            
        except requests.exceptions.RequestException as e:
            raise NetworkError(f"Failed to download {filename}: {e}", url=url, context=context)
        except Exception as e:
            raise FileOperationError(f"Error saving {filename}: {e}", file_path=filename, context=context)
    
    @log_operation("process_capec", "database_update")
    def _process_capec_data(self, zip_file: str) -> Dict[str, Any]:
        """Process CAPEC CSV data.

        The CSV member is read straight out of the archive; nothing is
        extracted to disk.
        """
        try:
            with ZipFile(zip_file, 'r') as zip_ref:
                if CAPEC_CSV_MEMBER not in zip_ref.namelist():
                    raise FileOperationError(
                        f"CAPEC archive has no {CAPEC_CSV_MEMBER} member",
                        file_path=zip_file,
                    )
                raw = zip_ref.read(CAPEC_CSV_MEMBER)

            capec_data: Dict[str, Any] = {}
            reader = csv.DictReader(io.StringIO(raw.decode('utf-8')))
            for row in reader:
                capec_id = row.get("'ID", "")
                if not capec_id:
                    self.logger.warning("CAPEC entry missing ID, skipping")
                    continue
                capec_data[capec_id] = {
                    "name": row.get("Name", ""),
                    "techniques": row.get("Taxonomy Mappings", ""),
                }

            self.logger.info(f"Processed {len(capec_data)} CAPEC entries")
            return capec_data

        except Exception as e:
            self.logger.error(f"Error processing CAPEC data: {e}")
            raise
    
    @staticmethod
    def _read_cwe_xml(zip_file: str) -> ET.Element:
        """Parse the single expected cwec_*.xml member straight out of the
        CWE archive; nothing is extracted to disk."""
        with ZipFile(zip_file, 'r') as zip_ref:
            xml_files = [
                f for f in zip_ref.namelist()
                if f.endswith('.xml') and '/' not in f and f.startswith('cwec_')
            ]
            if len(xml_files) != 1:
                raise FileOperationError(
                    f"Expected exactly one cwec_*.xml member in CWE zip, found {xml_files}",
                    file_path=zip_file,
                )
            with zip_ref.open(xml_files[0]) as xml_stream:
                return ET.parse(xml_stream).getroot()

    @log_operation("process_owasp", "database_update")
    def _process_owasp_data(self, zip_file: str) -> Dict[str, Any]:
        """Derive owasp_db.json from the CWE-1344 view in the CWE archive.
        Raises unless all ten OWASP Top Ten 2021 categories are present."""
        mapping = owasp_mapping_from_cwe_xml(self._read_cwe_xml(zip_file))
        self.logger.info(
            f"Derived OWASP Top Ten 2021 mapping: {len(mapping['categories'])} categories, "
            f"{len(mapping['cwe_mapping'])} CWEs"
        )
        return mapping

    @log_operation("process_cwe", "database_update")
    def _process_cwe_data(self, zip_file: str) -> Dict[str, Any]:
        """Process CWE XML data"""
        try:
            cwe_data: Dict[str, Any] = {}
            root = self._read_cwe_xml(zip_file)
            # MITRE bumps the namespace with each schema major (cwe-7 to cwe-8 in CWE 5.0), so take it from the root.
            ns = root.tag[:root.tag.index('}') + 1] if root.tag.startswith('{') else ''

            # Parse CWE entries
            for weakness in root.findall(f'.//{ns}Weakness'):
                cwe_id = weakness.get('ID')
                if cwe_id:
                    # Extract name (it's an XML attribute, not a child element)
                    name = weakness.get('Name', '')

                    # Extract description
                    desc_elem = weakness.find(f'{ns}Description')
                    description = desc_elem.text if desc_elem is not None else ''

                    # Extract parent relationships from Related_Weaknesses
                    child_of = []
                    for rel in weakness.findall(f'.//{ns}Related_Weakness'):
                        if rel.get('Nature') == 'ChildOf':
                            parent_id = rel.get('CWE_ID')
                            if parent_id:
                                child_of.append(parent_id)
                    
                    # Extract related attack patterns
                    related_capecs = []
                    for rel in weakness.findall(f'.//{ns}Related_Attack_Patterns/{ns}Related_Attack_Pattern'):
                        capec_id = rel.get('CAPEC_ID')
                        if capec_id:
                            related_capecs.append(capec_id)
                    
                    cwe_data[cwe_id] = {
                        'name': name,
                        'description': description,
                        'ChildOf': child_of,
                        'RelatedAttackPatterns': related_capecs
                    }
            
            self.logger.info(f"Processed {len(cwe_data)} CWE entries")
            return cwe_data
            
        except Exception as e:
            self.logger.error(f"Error processing CWE data: {e}")
            raise
    
    @log_operation("process_techniques", "database_update")
    def _process_techniques_data(self) -> Dict[str, Any]:
        """Process MITRE ATT&CK techniques data from STIX bundle"""
        try:
            techniques_data = {}

            # Download the enterprise ATT&CK STIX bundle (same source as APT processor)
            stix_url = config.get(
                'database.groups.url',
                'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
            )

            self.logger.info(f"Downloading ATT&CK STIX bundle for techniques...")
            stix_data = fetch_stix_bundle(stix_url)

            for obj in stix_data.get('objects', []):
                if obj.get('type') != 'attack-pattern':
                    continue
                if obj.get('revoked') or obj.get('x_mitre_deprecated'):
                    continue

                # Extract technique ID from external references
                technique_id = ''
                for ref in obj.get('external_references', []):
                    if ref.get('source_name') == 'mitre-attack':
                        technique_id = ref.get('external_id', '')
                        break

                if not technique_id:
                    continue

                # Strip the 'T' prefix for the lookup key (existing code expects numeric IDs)
                key = technique_id[1:] if technique_id.startswith('T') else technique_id

                # Determine framework from x_mitre_domains
                domains = obj.get('x_mitre_domains', [])
                framework = 'enterprise'
                if 'mobile-attack' in domains:
                    framework = 'mobile'
                elif 'ics-attack' in domains:
                    framework = 'ics'

                techniques_data[key] = {
                    'framework': framework,
                    'name': obj.get('name', ''),
                    'description': obj.get('description', '')[:200] if obj.get('description') else ''
                }

            self.logger.info(f"Processed {len(techniques_data)} technique entries from STIX")
            return techniques_data

        except Exception as e:
            self.logger.error(f"Error processing techniques data: {e}")
            raise
    
    @log_operation("process_technique_revocations", "database_update")
    def _process_technique_revocations(self) -> Dict[str, Any]:
        """Map revoked and deprecated ATT&CK technique IDs to their live
        replacements (None when there is none), from the STIX bundle."""
        stix_url = config.get(
            'database.groups.url',
            'https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json'
        )
        revocations = build_revocation_map(fetch_stix_bundle(stix_url))
        replaced = sum(1 for v in revocations.values() if v is not None)
        self.logger.info(
            f"Mapped {len(revocations)} retired techniques: {replaced} to a live "
            f"replacement, {len(revocations) - replaced} with none"
        )
        return dict(revocations)

    @log_operation("process_defend", "database_update")
    def _process_defend_data(self) -> Optional[Dict[str, Any]]:
        """
        Process D3FEND data by querying the D3FEND API for defensive techniques
        that counter ATT&CK techniques.

        Returns None when D3FEND is disabled or its input is missing, meaning
        "nothing to write": the existing file is left as is.
        """
        try:
            defend_data: Dict[str, Any] = {}
            
            # Check if D3FEND is enabled in config
            if not config.get('api.d3fend.enabled', True):
                self.logger.info("D3FEND integration is disabled in config")
                return None
            
            # Load the techniques database to get ATT&CK technique IDs
            techniques_file = config.get_database_path('techniques')
            if not os.path.exists(techniques_file):
                self.logger.warning("Techniques database not found, skipping D3FEND update")
                return None
            
            with open(techniques_file, 'r') as f:
                techniques_db = json.load(f)
            
            d3fend_base_url = config.get('api.d3fend.base_url')
            timeout = config.get('api.d3fend.timeout', 30)

            # The ontology gives the canonical IDs (D3-FA, D3-NTA, ...). Fail
            # closed without it: fragment names in place of D3 IDs would
            # change every published D3FEND ID while the run read green.
            self._d3fend_canonical_ids = self._fetch_d3fend_canonical_ids()
            self.logger.info(f"Loaded {len(self._d3fend_canonical_ids)} D3FEND canonical ID mappings")

            self.logger.info(f"Fetching D3FEND countermeasures for {len(techniques_db)} techniques...")
            
            # Process each technique to find D3FEND countermeasures
            processed_count = 0
            
            # Fail closed: a 404 means "no mapping for this technique"; any
            # other outcome (timeout, connection error, 5xx, 429 after
            # retries, bad JSON) raises, so update_database keeps the
            # previous file instead of publishing a partial map.
            for technique_id in techniques_db.keys():
                # Normalize technique ID format (e.g., "1059" -> "T1059")
                attack_id = technique_id if technique_id.startswith('T') else f"T{technique_id}"

                # Query D3FEND API (requires .json extension)
                url = f"{d3fend_base_url}{attack_id}.json"
                response = self._d3fend_get(url, timeout)

                if response.status_code == 200:
                    try:
                        d3fend_response = response.json()
                    except ValueError as e:
                        raise RuntimeError(f"D3FEND returned invalid JSON for {attack_id}: {e}") from e

                    defensive_techniques = self._extract_d3fend_techniques(d3fend_response)

                    if defensive_techniques:
                        defend_data[attack_id] = {
                            'attack_technique': attack_id,
                            'defensive_techniques': defensive_techniques
                        }
                        processed_count += 1

                # Rate limiting - be respectful to the API
                time.sleep(0.1)

            self.logger.info(f"D3FEND processing complete: {processed_count} techniques with countermeasures")
            return defend_data
            
        except Exception as e:
            self.logger.error(f"Error processing D3FEND data: {e}")
            raise
    
    def _fetch_d3fend_canonical_ids(self) -> Dict[str, str]:
        """Map each D3FEND ontology fragment to its canonical ID.

        Raises on anything but a 200 whose @graph yields at least one
        mapping, so the defend step fails and keeps the previous file.
        """
        ontology_url = D3FEND_ONTOLOGY_URL
        self.logger.info("Fetching D3FEND ontology for canonical ID mapping...")
        response = get_with_retry(ontology_url, timeout=download_timeout())
        if response.status_code != 200:
            raise RuntimeError(f"D3FEND ontology returned HTTP {response.status_code}")
        try:
            graph = response.json().get('@graph')
        except (ValueError, AttributeError) as e:
            raise RuntimeError(f"D3FEND ontology is not a JSON-LD object: {e}") from e
        if not isinstance(graph, list):
            raise RuntimeError("D3FEND ontology has no @graph list")
        canonical: Dict[str, str] = {}
        for item in graph:
            if not isinstance(item, dict):
                continue
            d3id = item.get('d3f:d3fend-id')
            at_id = item.get('@id', '')
            if isinstance(d3id, str) and d3id and isinstance(at_id, str) and at_id.startswith('d3f:'):
                canonical[at_id[len('d3f:'):]] = d3id
        if not canonical:
            raise RuntimeError("D3FEND ontology yielded no canonical ID mappings")
        return canonical

    def _d3fend_get(self, url: str, timeout: float) -> requests.Response:
        """GET a D3FEND technique URL, returning only a 200 or 404 response.

        Connection errors, timeouts, 429 and 5xx are retried with backoff up
        to D3FEND_ATTEMPTS times, then raise. Any other status raises at once.
        """
        last_error = ""
        for attempt in range(1, D3FEND_ATTEMPTS + 1):
            try:
                response = requests.get(url, timeout=timeout)
            except requests.exceptions.RequestException as e:
                last_error = f"{type(e).__name__}: {e}"
            else:
                if response.status_code in (200, 404):
                    return response
                if response.status_code != 429 and response.status_code < 500:
                    raise RuntimeError(f"D3FEND returned HTTP {response.status_code} for {url}")
                last_error = f"HTTP {response.status_code}"
            if attempt < D3FEND_ATTEMPTS:
                time.sleep(D3FEND_BACKOFF_SECONDS * attempt)
        raise RuntimeError(f"D3FEND request failed after {D3FEND_ATTEMPTS} attempts for {url}: {last_error}")

    def _extract_d3fend_techniques(self, d3fend_response: Dict[str, Any]) -> List[Dict[str, str]]:
        """Extract defensive technique information from D3FEND API response.

        A reply without a results.bindings list raises, so the fail-closed
        update keeps the previous file (every live reply has one, empty when
        the technique has no defenses). A single malformed binding is skipped
        with a warning instead of costing the technique its good bindings.
        """
        # D3FEND API response nests data under off_to_def
        off_to_def = d3fend_response.get('off_to_def', d3fend_response) if isinstance(d3fend_response, dict) else None
        results = off_to_def.get('results') if isinstance(off_to_def, dict) else None
        bindings = results.get('bindings') if isinstance(results, dict) else None
        if not isinstance(bindings, list):
            raise RuntimeError("D3FEND reply has no results.bindings list")

        defensive_techniques = []
        for binding in bindings:
            try:
                technique_info = {}

                # Extract defensive technique ID
                if 'def_tech' in binding:
                    def_tech_uri = binding['def_tech'].get('value', '')
                    # Extract fragment from URI (e.g., "http://d3fend.mitre.org/ontologies/d3fend.owl#UserAccountManagement")
                    if '#' in def_tech_uri:
                        fragment = def_tech_uri.split('#')[-1]
                        # Canonical D3FEND ID (e.g., D3-FA). A fragment the
                        # ontology does not name fails the step rather than
                        # publishing a fragment name as an ID.
                        canonical_id = self._d3fend_canonical_ids.get(fragment)
                        if canonical_id is None:
                            raise RuntimeError(
                                f"D3FEND technique {fragment!r} is not in the ontology's canonical IDs"
                            )
                        technique_info['id'] = canonical_id
                        technique_info['d3fend_fragment'] = fragment

                # Extract technique label/name
                if 'def_tech_label' in binding:
                    technique_info['name'] = binding['def_tech_label'].get('value', '')

                # Extract definition if available
                if 'def_artifact_rel_label' in binding:
                    technique_info['relationship'] = binding['def_artifact_rel_label'].get('value', '')
            except (AttributeError, TypeError) as e:
                self.logger.warning(f"Skipping malformed D3FEND binding {binding!r:.200}: {e}")
                continue

            if technique_info.get('id'):
                defensive_techniques.append(technique_info)

        # Remove duplicates based on ID
        seen_ids = set()
        unique_techniques = []
        for tech in defensive_techniques:
            if tech['id'] not in seen_ids:
                seen_ids.add(tech['id'])
                unique_techniques.append(tech)

        return unique_techniques

    def _update_kev_database(self) -> Dict[str, Any]:
        """Download and process CISA KEV data"""
        kev_processor = KEVProcessor()
        raw_data = kev_processor.download()
        return kev_processor._process_kev_data(raw_data)

    def _update_vulnrichment_database(self) -> Dict[str, Any]:
        """Download and process CISA Vulnrichment data.

        Raises when the processor reports failure: its in-memory dict is empty
        or stale in that case and must never reach disk.
        """
        vr_processor = VulnrichmentProcessor()
        if not vr_processor.update():
            raise RuntimeError("Vulnrichment update failed; keeping the existing database")
        return vr_processor.vulnrichment_db

    def _update_groups_database(self) -> Dict[str, Any]:
        """Download and process ATT&CK Groups STIX data"""
        apt_processor = APTProcessor()
        stix_data = apt_processor.download()
        return apt_processor._process_stix_data(stix_data)

    def _update_epss_database(self) -> int:
        """Fetch EPSS and publish the curated-tier file. The processor owns
        the write (compact JSON, floor on the bulk row count); raises on any
        failure so update_database reports it and keeps the existing file.
        Returns the curated count, 0 when it skipped the write."""
        return self.epss_processor.write_curated(self.epss_processor.fetch())

    def _update_ctid_database(self) -> None:
        """Fetch the newest CTID KEV mapping file and write ctid_db.json. The
        processor owns the write (compact JSON, floor on the CVE count);
        raises on any failure so update_database keeps the existing file."""
        CTIDProcessor().update()

    def _save_database(
        self,
        data: Dict[str, Any],
        file_path: str,
        counter: Callable[[Any], int] = count_records,
        floor: float = REFERENCE_DB_FLOOR,
    ) -> None:
        """Floor-check and atomically save a reference DB (JSON or JSONL)."""
        count = write_reference_db(file_path, data, counter, floor=floor)
        self.logger.info(f"Saved {count} entries to {file_path}")

    @performance_timer("update_database")
    def update_database(self, db_name: str) -> bool:
        """Update a specific database. Returns False on any failure, leaving
        the existing file untouched."""
        if db_name not in self.databases:
            self.logger.error(f"Unknown database: {db_name}")
            return False

        db_config = self.databases[db_name]
        self.fresh_writes.discard(db_name)

        try:
            data: Optional[Dict[str, Any]]
            if db_name in ('capec', 'cwe', 'owasp'):
                with tempfile.TemporaryDirectory(prefix=f"tip_{db_name}_") as tmp:
                    zip_file = str(Path(tmp) / f"{db_name}_data.zip")
                    self._download_file(db_config['url'], zip_file)
                    data = db_config['processor'](zip_file)
            elif db_name == 'epss':
                # 0 means no entity index yet: nothing written, so not fresh.
                if db_config['processor']():
                    self.fresh_writes.add(db_name)
                return True
            elif db_name == 'ctid':
                db_config['processor']()
                self.fresh_writes.add(db_name)
                return True
            else:
                data = db_config['processor']()

            if data is None:
                self.logger.info(f"{db_name}: nothing to write, existing file kept")
                return True

            if db_name == 'groups':
                # I32: the floor counts groups, not citations; refuse a
                # file whose CVE attributions collapsed, and keep the
                # published one. T16.1: a refusal is a failed step, not a
                # quiet success, so it exits the run non-zero (same rule as
                # every other failed database) and pipeline_alert.py opens
                # an issue on it. The published file is still never touched.
                refused = attributions_collapsed(data, db_config['file'])
                if refused:
                    self.logger.warning(f"groups: not written: {refused}")
                    return False
            counter = {'groups': count_groups, 'owasp': count_owasp}.get(db_name, count_records)
            self._save_database(data, db_config['file'], counter,
                                SHRINK_FLOORS.get(db_name, REFERENCE_DB_FLOOR))
            self.fresh_writes.add(db_name)
            return True

        except Exception as e:
            self.logger.error(f"Failed to update {db_name} database: {e}")
            return False
    
    @performance_timer("update_all_databases")
    def update_all_databases(self) -> Dict[str, bool]:
        """Update all databases"""
        results = {}
        self.fresh_writes = set()

        # Update databases in dependency order
        update_order = [
            'capec', 'cwe', 'owasp', 'techniques', 'technique_revocations', 'defend',
            'kev', 'vulnrichment', 'groups', 'epss', 'ctid',
        ]
        
        for db_name in update_order:
            self.logger.info(f"Updating {db_name} database...")
            results[db_name] = self.update_database(db_name)
            
            if not results[db_name]:
                self.logger.error(f"Failed to update {db_name} database")
                # Continue with other databases
        
        return results
    
    @staticmethod
    def _count_entries(db_name: str, file_path: str) -> int:
        """Records in a reference DB file, counted the way its writer counts
        them (JSONL line records, groups, OWASP categories, CTID CVEs),
        except EPSS: the curated scores the file holds, not the bulk total
        its floor check uses. Raises on an unreadable or misshapen file."""
        if file_path.endswith('.jsonl'):
            records: Dict[str, Any] = {}
            with open(file_path, 'r', encoding='utf-8') as f:
                for line in f:
                    if line.strip():
                        records.update(json.loads(line))
            return len(records)
        with open(file_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
        if db_name == 'epss':
            scores = data.get('scores') if isinstance(data, dict) else None
            if not isinstance(scores, dict):
                raise ValueError("epss_curated.json has no scores map")
            return len(scores)
        counter = {'groups': count_groups, 'owasp': count_owasp, 'ctid': count_ctid}.get(db_name, count_records)
        return counter(data)

    def get_database_status(self) -> Dict[str, Any]:
        """Per database: whether its file exists, its record count and
        modification time, or the error that kept it from being read."""
        status: Dict[str, Any] = {}
        for db_name, db_config in self.databases.items():
            file_path = db_config['file']
            if not os.path.exists(file_path):
                status[db_name] = {'exists': False}
                continue
            try:
                status[db_name] = {
                    'exists': True,
                    'entries': self._count_entries(db_name, file_path),
                    'last_modified': datetime.fromtimestamp(os.path.getmtime(file_path)).isoformat(),
                }
            except (OSError, ValueError, AttributeError) as e:
                status[db_name] = {'exists': True, 'error': str(e)}
        return status

def main():
    """Main entry point for database updates"""
    import argparse
    
    parser = argparse.ArgumentParser(description='Update Threat Intelligence Pipeline databases')
    parser.add_argument('--database', '-d',
                       choices=['capec', 'cwe', 'owasp', 'techniques', 'technique_revocations', 'defend', 'all'],
                       default='all', help='Database to update')
    parser.add_argument('--status', '-s', action='store_true',
                       help='Show database status')
    
    args = parser.parse_args()
    
    manager = DatabaseManager()
    
    if args.status:
        status = manager.get_database_status()
        print(json.dumps(status, indent=2))
        return
    
    if args.database == 'all':
        results = manager.update_all_databases()
        print(f"Database update results: {results}")
    else:
        success = manager.update_database(args.database)
        print(f"Database {args.database} update: {'Success' if success else 'Failed'}")

if __name__ == "__main__":
    main()
