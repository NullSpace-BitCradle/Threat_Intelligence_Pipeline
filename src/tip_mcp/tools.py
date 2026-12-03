"""Tool implementations for TIP MCP.

Each *_impl function takes an IndexLoader as its first argument so tests can
inject a fixture loader without spinning up the MCP server. The server module
re-exports thin wrappers decorated with @mcp.tool().

Type vocabulary: the entity graph (entity_index.json) names its types
``cve, cwe, capec, technique, defend, apt_group, owasp, campaign``. Tools
accept those names plus the legacy aliases ``d3fend`` (for ``defend``) and
``apt`` (for ``apt_group``), and ``kev`` (CVE targets flagged KEV). Every rel
and hit the tools emit uses the graph names, on both the entity path and the
shard path.
"""

from __future__ import annotations

import re
from typing import Any, Optional

from tip_intel import cve_blocks
from tip_intel.search_terms import tokenize_name
from tip_intel.link_tiers import (
    CTID_DEFEND_SOURCE,
    CTID_FIELD,
    CTID_SOURCE,
    CTID_TIER,
    INFERRED_FIELD,
    INFERRED_TIER,
    TIER_RANK,
)

from .loader import LINK_EXTRA_FIELDS, IndexLoader, IndexNotLoadedError, ShardReadError, link_provenance
from .schema import ErrorCode, error_response, ok_response

# Types as the entity graph names them.
GRAPH_TYPES = (
    "cve",
    "cwe",
    "capec",
    "technique",
    "defend",
    "apt_group",
    "owasp",
    "campaign",
)
# Legacy names accepted on input and mapped to the graph name.
TYPE_ALIASES = {"d3fend": "defend", "apt": "apt_group"}
# Source of a CVE to APT group link: ATT&CK cites the CVE for the group (I32).
ATTRIBUTION_SOURCE = "MITRE ATT&CK"
# Pseudo-type: CVE targets whose entity carries kev=true.
KEV_TYPE = "kev"

# Every type name a caller may pass (graph names, aliases, kev).
VALID_TYPES = set(GRAPH_TYPES) | set(TYPE_ALIASES) | {KEV_TYPE}

# CVE suffixes are 4 to 7 digits today; allow up to 19. An unbounded suffix
# would reach int() in the loader and raise past Python's digit limit.
_CVE_ID_RE = re.compile(r"^CVE-\d{4}-\d{4,19}$", re.IGNORECASE | re.ASCII)
_CVE_SHAPED_RE = re.compile(r"^CVE-\d{4}-\d+$", re.IGNORECASE | re.ASCII)


def _overlong_cve_error(value: str) -> Optional[dict]:
    """bad_param for an id shaped like a CVE whose suffix is too long to be real."""
    text = value.strip()
    if _CVE_SHAPED_RE.match(text) and not _CVE_ID_RE.match(text):
        return error_response(
            ErrorCode.BAD_PARAM,
            f"cve id {text[:24]!r}... has a suffix longer than 19 digits",
            hint="Expected CVE-YYYY-NNNN with 4 to 19 digits after the year.",
        )
    return None
# IDs whose canonical form is upper case.
_UPPER_ID_RE = re.compile(
    r"^(?:(?:CVE|CWE|CAPEC)-.+|T\d{4}(?:\.\d{3})?|[GCS]\d{4}|D3-.+|A\d{2}:\d{4})$",
    re.IGNORECASE,
)
_TECH_NUM_RE = re.compile(r"^\d{4}(?:\.\d{3})?$")


def normalize_type(value: Any) -> Optional[str]:
    """Map a caller-supplied type name to its graph name, or None if unknown."""
    if not isinstance(value, str):
        return None
    t = value.strip().lower()
    t = TYPE_ALIASES.get(t, t)
    return t if t in GRAPH_TYPES or t == KEV_TYPE else None


def normalize_entity_id(value: str) -> str:
    """Strip whitespace and upper-case IDs whose canonical form is upper case
    (CVE-, CWE-, CAPEC-, T-ids, G/C/S ids, D3- ids, OWASP Axx:yyyy). Other
    IDs (D3FEND names like 'AccessModeling') keep their case; lookups fall
    back to a case-insensitive match for those."""
    s = value.strip()
    return s.upper() if _UPPER_ID_RE.match(s) else s


def _ensure_loaded(loader: IndexLoader) -> Optional[dict]:
    """Load indexes on first use. Returns an index_not_loaded envelope when
    they are missing or corrupt, None when the loader is ready."""
    if loader.loaded:
        return None
    try:
        loader.load()
    except IndexNotLoadedError as exc:
        return error_response(
            ErrorCode.INDEX_NOT_LOADED,
            str(exc),
            hint="Run the TIP pipeline to regenerate docs/data, or set TIP_DATA_DIR.",
        )
    return None


def _type_matches(
    loader: IndexLoader, want: str, ttype: Optional[str], rel_type: str, tid: str, target: Optional[dict]
) -> bool:
    if want == KEV_TYPE:
        return ttype == "cve" and _kev_flag(loader, tid, target)
    return ttype == want or rel_type == want


def _norm_ref(value: Any, prefix: str) -> str:
    """Prefix a bare numeric reference (shards mix '664' and 'CWE-400')."""
    s = str(value).strip()
    if s.isdigit():
        return f"{prefix}{s}"
    return s.upper() if s.upper().startswith(prefix) else s


def _norm_technique(value: Any) -> str:
    s = str(value).strip()
    if _TECH_NUM_RE.match(s):
        return f"T{s}"
    return s.upper() if s[:1] in ("t", "T") and _TECH_NUM_RE.match(s[1:]) else s


def _shard_rels(payload: dict) -> list[dict]:
    """Project a shard CVE payload's enrichment lists into rel dicts.

    Returns {target_id, rel_type, source} entries in the graph vocabulary
    (cwe, capec, technique, owasp, defend, apt_group), with IDs normalized to
    the graph's form. Used by both lookup_entity and pivot_from_entity so the
    two tools project the same graph out of a shard.

    I29 shards list ids reached only through an inherited parent CWE in
    CAPEC_INHERITED, TECHNIQUES_INHERITED and OWASP_INHERITED, and flag such
    DEFEND entries; those rels carry inherited: true. CWE rels are the
    NVD-assigned CWEs only (the parents are the record's cwe_inherited), as
    in the entity index. Legacy shards produce no inherited flag.

    I21 shards add TECHNIQUES_CTID (MITRE CTID analyst mappings) and
    TECHNIQUES_INFERRED (one technique inferred from the CVSS vector). Those
    technique rels carry their own source and tier (official, inferred) and
    mapping_type, comment or rule; a CTID statement wins over a chain path
    to the same technique.

    I32 shards list in APT_GROUPS the groups ATT&CK cites for the CVE, each
    with its citing object (via, via_type, via_target); those rels are
    official, sourced to MITRE ATT&CK. An entry without ``via`` is an older
    technique-overlap guess and gives no rel.
    """
    rels: list[dict] = []
    seen: set[tuple[str, str]] = set()

    def add(target_id: str, rel_type: str, source: str = "shard", inherited: bool = False) -> Optional[dict]:
        if not target_id or (target_id, rel_type) in seen:
            return None
        seen.add((target_id, rel_type))
        rel: dict = {"target_id": target_id, "rel_type": rel_type, "source": source}
        if inherited:
            rel["inherited"] = True
        rels.append(rel)
        return rel

    def add_extra(entry: Any, tier: str) -> None:
        if not isinstance(entry, dict) or not entry.get("id"):
            return
        default = CTID_SOURCE if tier == CTID_TIER else "TIP inference"
        rel = add(_norm_technique(entry["id"]), "technique", str(entry.get("source") or default))
        if rel is None:
            return
        rel["tier"] = tier
        for key in LINK_EXTRA_FIELDS:
            if entry.get(key) is not None:
                rel[key] = entry[key]

    # Direct lists first, so an id in both is never flagged inherited.
    both = ((False, ""), (True, "_INHERITED"))
    for cwe in payload.get("CWE", []) or []:
        add(_norm_ref(cwe, "CWE-"), "cwe")
    for inh, suffix in both:
        for capec in payload.get("CAPEC" + suffix, []) or []:
            add(_norm_ref(capec, "CAPEC-"), "capec", inherited=inh)
    # CTID first: its statement outranks a chain path to the same technique.
    for entry in payload.get(CTID_FIELD, []) or []:
        add_extra(entry, CTID_TIER)
    for inh, suffix in both:
        for tech in payload.get("TECHNIQUES" + suffix, []) or []:
            add(_norm_technique(tech), "technique", inherited=inh)
    for entry in payload.get(INFERRED_FIELD, []) or []:
        add_extra(entry, INFERRED_TIER)
    for inh, suffix in both:
        for owasp in payload.get("OWASP" + suffix, []) or []:
            add(str(owasp).strip(), "owasp", inherited=inh)
    defends = [d for d in payload.get("DEFEND", []) or [] if isinstance(d, dict) and d.get("id")]
    for defend in sorted(defends, key=lambda d: d.get("inherited") is True):
        rel = add(str(defend["id"]), "defend", inherited=defend.get("inherited") is True)
        if rel is None:
            continue
        if defend.get("relationship") is not None:
            rel["relationship"] = defend["relationship"]
        if defend.get("name") is not None:
            rel["name"] = defend["name"]
    for group in payload.get("APT_GROUPS", []) or []:
        if not isinstance(group, dict) or not group.get("via") or not group.get("via_type"):
            continue
        rel = add(str(group.get("id") or "").strip().upper(), "apt_group", ATTRIBUTION_SOURCE)
        if rel is None:
            continue
        rel["tier"] = "official"
        for key in ("via", "via_type", "via_target"):
            if group.get(key):
                rel[key] = str(group[key])
    return rels


# The CVE intelligence blocks (kev_detail, ssvc, cisa_cvss, cvss version/source,
# D3FEND semantics) are defined once in tip_intel.cve_blocks and shared with the
# entity-index generator. cve_blocks.enrich(record, payload) is the single
# projection used by both surfaces; see that module for the field contract.


def _build_shard_record(
    cve_id: str, payload: dict, shard_name: str
) -> dict:
    """Project a shard CVE payload onto the same shape as an entity record.

    The shard has raw enrichment fields (DESCRIPTION, CWE, CVSS, ...). The
    entity_index format is snake_cased with a flat rels list, so we adapt.
    """
    description = payload.get("DESCRIPTION") or ""
    first_sentence = description.split(". ", 1)[0].strip() if description else ""
    name = first_sentence or cve_id.upper()

    kev = payload.get("KEV")
    record: dict = {
        "id": cve_id.upper(),
        "type": "cve",
        "name": name,
        "phase": "vulnerability",
        "kev": bool(kev.get("inKEV")) if isinstance(kev, dict) else bool(kev),
        "description": description,
        "rels": _shard_rels(payload),
    }
    if "CWE_INHERITED" in payload:
        record["cwe_inherited"] = [_norm_ref(c, "CWE-") for c in payload.get("CWE_INHERITED") or []]
    cvss = payload.get("CVSS")
    if isinstance(cvss, dict):
        if cvss.get("score") is not None:
            record["cvss_score"] = cvss.get("score")
        if cvss.get("severity"):
            record["severity"] = cvss.get("severity")
        if cvss.get("vector"):
            record["cvss_vector"] = cvss.get("vector")
    if payload.get("PUBLISHED"):
        record["published"] = payload["PUBLISHED"]
    if payload.get("LAST_MODIFIED"):
        record["last_modified"] = payload["LAST_MODIFIED"]
    if payload.get("VULN_STATUS"):
        record["vuln_status"] = payload["VULN_STATUS"]
    refs = payload.get("REFERENCES")
    if isinstance(refs, list) and refs:
        record["references"] = refs
    cve_blocks.enrich(record, payload)
    return record


def _resolve_epss(
    loader: IndexLoader, cve_id: str, weekly: Optional[dict], weekly_source: Optional[str]
) -> tuple[Optional[dict], Optional[str]]:
    """EPSS {score, percentile, date, model_version?} for a CVE and where it
    came from.

    The value with the newer score date wins. The daily epss_curated.json
    wins a tie, and it can lose to the weekly value on the entity record or
    shard when it is older (a --cve-only run writes shards after the last
    daily file). ISO dates compare correctly as strings.
    """
    daily_block: Optional[dict] = None
    daily = loader.epss_curated
    if daily is not None:
        entry = daily["scores"].get(cve_id.upper())
        if isinstance(entry, dict):
            daily_block = cve_blocks.epss_block({"EPSS": {
                **entry, "date": daily["date"], "model_version": daily.get("model_version"),
            }})
    if daily_block is not None and not (weekly and str(weekly.get("date", "")) > daily_block["date"]):
        return daily_block, "epss_curated.json"
    if weekly:
        return weekly, weekly_source
    return None, None


def _not_found(loader: IndexLoader, entity_id: str) -> dict:
    hint = (
        "Only curated CVEs (KEV, CISA vulnrichment, APT-linked) are in the entity "
        "graph; other ingested CVEs are served from the per-year shards."
    )
    if _CVE_ID_RE.match(entity_id) and loader.cve_known(entity_id) is False:
        hint = "cve_ids_index.json does not list this CVE, so the pipeline has not ingested it."
    return error_response(
        ErrorCode.NOT_FOUND,
        f"entity {entity_id!r} not in entity graph",
        hint=hint,
    )


def _shard_error(exc: ShardReadError) -> dict:
    return error_response(
        ErrorCode.DATA_CORRUPT,
        str(exc),
        hint="The CVE year shard is corrupt; rerun the pipeline to rewrite it.",
    )


def _apply_kev_db(loader: IndexLoader, record: dict, meta: dict) -> None:
    """Overwrite a CVE record's kev flag and kev_detail from kev_db.json, the
    daily catalog kev_status reads. The graph and shards only change weekly,
    so a CVE CISA added since then would otherwise read as not in KEV."""
    kev_db = loader.kev_db
    if kev_db is None:
        return
    entry = kev_db.get(record["id"].upper())
    record["kev"] = _kev_listed(entry)
    detail = {k: entry[k] for _, k in _KEV_FIELDS if entry.get(k) is not None} if entry and record["kev"] else None
    if detail:
        record["kev_detail"] = detail
    else:
        record.pop("kev_detail", None)
    meta["kev_source"] = "kev_db.json"
    if record["id"].upper() in loader.kev_malformed:
        meta.setdefault("warnings", []).append(
            f"kev_db.json entry for {record['id'].upper()} is not an object; treated as listed with no details."
        )


def lookup_entity_impl(loader: IndexLoader, entity_id: str) -> dict:
    """Look up a single entity by ID.

    Falls back to the per-year CVE JSONL shard when the ID looks like a CVE
    but is not present in the enriched entity graph. This lets callers find
    any CVE that the pipeline has ingested, even those below the curated
    threshold.
    """
    if not entity_id or not isinstance(entity_id, str) or not entity_id.strip():
        return error_response(ErrorCode.BAD_PARAM, "entity_id must be a non-empty string")
    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded
    entity_id = normalize_entity_id(entity_id)
    overlong = _overlong_cve_error(entity_id)
    if overlong is not None:
        return overlong

    key = loader.resolve_entity_key(entity_id)
    if key is not None:
        entity = loader.entities[key]
        rels_out = []
        for rel_type, rel_body in (entity.get("rels") or {}).items():
            marked = set(rel_body.get("inherited") or [])
            for tid in rel_body.get("ids", []):
                # Per-link provenance (I21): CTID and inferred links carry
                # their own source and tier, never the body's chain label.
                prov = link_provenance(rel_body, tid)
                rel = {"target_id": tid, "rel_type": rel_type, **prov}
                if rel.get("tier") is None:
                    rel.pop("tier")
                if tid in marked:
                    rel["inherited"] = True
                rels_out.append(rel)

        # Every field the entity carries (description, CVSS, dates,
        # references, the tip_intel blocks kev_detail/ssvc/cisa_cvss/
        # cvss_version/cvss_source, prov, campaign dates, ...) is served
        # straight from entity_index.json, so it survives absent shards.
        record = {k: v for k, v in entity.items() if k != "rels"}
        record["id"] = entity.get("id", key)
        record["type"] = entity.get("type")
        record["name"] = entity.get("name")
        record["phase"] = entity.get("phase")
        record["kev"] = bool(entity.get("kev", False))
        record["rels"] = rels_out

        meta: dict = {"source": "entity_index.json", "rel_count": len(rels_out)}
        indexed_epss = "epss" in record
        # The shard adds what the index does not carry: D3FEND relationship
        # semantics on defend rels, and intel blocks for indexes generated
        # before the generator emitted them. enrich() never overwrites.
        if record.get("type") == "cve":
            try:
                shard_hit = loader.find_cve_in_shards(record["id"])
            except ShardReadError as exc:
                shard_hit = None
                meta["shard_error"] = str(exc)
            if shard_hit is not None:
                cve_blocks.enrich(record, shard_hit[0])
                meta["enriched_from_shard"] = True
            # After enrich, which would refill kev_detail from a stale shard.
            _apply_kev_db(loader, record, meta)
            # Additive: every CVE record carries epss, null when unknown.
            record["epss"], meta["epss_source"] = _resolve_epss(
                loader, record["id"], record.get("epss"),
                "entity_index.json" if indexed_epss else "shard",
            )
        return ok_response(record, meta=meta)

    # Shard fallback: only for syntactically valid CVE IDs.
    if _CVE_ID_RE.match(entity_id):
        try:
            shard_hit = loader.find_cve_in_shards(entity_id)
        except ShardReadError as exc:
            return _shard_error(exc)
        if shard_hit is not None:
            payload, shard_name = shard_hit
            record = _build_shard_record(entity_id, payload, shard_name)
            record["epss"], epss_source = _resolve_epss(loader, record["id"], record.get("epss"), "shard")
            meta = {
                "source": "shard", "shard": shard_name, "rel_count": len(record["rels"]),
                "epss_source": epss_source,
            }
            _apply_kev_db(loader, record, meta)
            return ok_response(record, meta=meta)

    return _not_found(loader, entity_id)


def pivot_from_entity_impl(
    loader: IndexLoader,
    entity_id: str,
    target_type: Optional[str] = None,
) -> dict:
    """Return entities related to entity_id, optionally filtered by target type.

    Falls back to the per-year CVE JSONL shard when the ID looks like a CVE
    but is not present in the enriched entity graph, so any CVE the pipeline
    has ingested can be pivoted from, not just the curated subset.
    """
    if not entity_id or not isinstance(entity_id, str) or not entity_id.strip():
        return error_response(ErrorCode.BAD_PARAM, "entity_id is required")

    want: Optional[str] = None
    if target_type is not None:
        want = normalize_type(target_type)
        if want is None:
            return error_response(
                ErrorCode.INVALID_TYPE,
                f"target_type {target_type!r} not one of {sorted(VALID_TYPES)}",
                hint="Graph names: " + ", ".join(GRAPH_TYPES) + "; aliases d3fend=defend, apt=apt_group.",
            )

    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded
    entity_id = normalize_entity_id(entity_id)
    overlong = _overlong_cve_error(entity_id)
    if overlong is not None:
        return overlong

    key = loader.resolve_entity_key(entity_id)
    if key is not None:
        entity = loader.entities[key]
        hits = []
        for rel_type, rel_body in (entity.get("rels") or {}).items():
            marked = set(rel_body.get("inherited") or [])
            for tid in rel_body.get("ids", []):
                target = loader.entities.get(tid)
                if target is None:
                    continue
                ttype = target.get("type")
                if want is not None and not _type_matches(loader, want, ttype, rel_type, tid, target):
                    continue
                hit = {
                    "id": target.get("id", tid),
                    "type": ttype,
                    "name": target.get("name"),
                    "rel_type": rel_type,
                    # Provenance of the link itself (additive), so a
                    # derived mapping never reads as a stated fact; per
                    # link when the index says so (I21).
                    **link_provenance(rel_body, tid),
                }
                # Additive (I29): reached only through an inherited parent CWE.
                if tid in marked:
                    hit["inherited"] = True
                hits.append(hit)
        return ok_response(hits, meta={"source": "entity_index.json", "count": len(hits)})

    # Shard fallback: only for syntactically valid CVE IDs.
    if _CVE_ID_RE.match(entity_id):
        try:
            shard_hit = loader.find_cve_in_shards(entity_id)
        except ShardReadError as exc:
            return _shard_error(exc)
        if shard_hit is not None:
            payload, shard_name = shard_hit
            hits = []
            for rel in _shard_rels(payload):
                tid = rel["target_id"]
                rtype = rel["rel_type"]
                target = loader.entities.get(tid)
                if target is not None:
                    ttype = target.get("type")
                    name = target.get("name")
                else:
                    # Target not in the entity graph. Fall back to the bare ID;
                    # the rel label is already a graph type name.
                    ttype = rtype
                    name = rel.get("name") or tid
                if want is not None and not _type_matches(loader, want, ttype, rtype, tid, target):
                    continue
                shard_hit_rel = {
                    "id": tid,
                    "type": ttype,
                    "name": name,
                    "rel_type": rtype,
                    # Shard enrichment lists are pipeline output, not a
                    # source's own statement, so they are derived. CTID and
                    # inferred technique rels carry their own (I21).
                    "source": rel["source"] if rel.get("tier") else "Pipeline (shard enrichment)",
                    "tier": rel.get("tier") or "derived",
                }
                for key in LINK_EXTRA_FIELDS:
                    if rel.get(key) is not None:
                        shard_hit_rel[key] = rel[key]
                if rel.get("inherited"):
                    shard_hit_rel["inherited"] = True
                hits.append(shard_hit_rel)
            return ok_response(
                hits,
                meta={"source": "shard", "shard": shard_name, "count": len(hits)},
            )

    return _not_found(loader, entity_id)


def search_threat_intel_impl(
    loader: IndexLoader,
    query: str,
    limit: int = 20,
    types: Any = None,
) -> dict:
    """Search the inverted index by query string, ranked by match count.

    ``types`` arrives from MCP clients unvalidated, so it is typed Any and
    checked here: None or a list of type names.
    """
    if not query or not isinstance(query, str):
        return error_response(ErrorCode.BAD_PARAM, "query must be a non-empty string")
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        return error_response(ErrorCode.BAD_PARAM, "limit must be a positive integer")

    if types is not None and not isinstance(types, list):
        return error_response(
            ErrorCode.BAD_PARAM,
            f"types must be a list of type names, got {type(types).__name__}",
        )

    wanted: Optional[set[str]] = None
    if types:
        wanted = set()
        for t in types:
            nt = normalize_type(t)
            if nt is None:
                return error_response(
                    ErrorCode.INVALID_TYPE,
                    f"type {t!r} not one of {sorted(VALID_TYPES)}",
                )
            wanted.add(nt)

    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded

    # A word the index holds whole (an ID, an alias) stays whole; otherwise it
    # splits on the punctuation the index split names on, so "HTTP/2" and
    # "reset." still match.
    tokens = []
    for word in query.lower().split():
        tokens.extend([word] if word in loader.search_index else tokenize_name(word))
    if not tokens:
        return ok_response([], meta={"source": "search_index.json", "count": 0})

    scores: dict = {}
    for tok in tokens:
        for eid in loader.search_index.get(tok, []):
            scores[eid] = scores.get(eid, 0) + 1

    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))

    hits = []
    for eid, score in ranked:
        ent = loader.entities.get(eid)
        if ent is None:
            continue
        ttype = ent.get("type")
        if wanted is not None and not any(_type_matches(loader, w, ttype, "", eid, ent) for w in wanted):
            continue
        hits.append(
            {
                "id": ent.get("id", eid),
                "type": ttype,
                "name": ent.get("name"),
                "score": score,
            }
        )
        if len(hits) >= limit:
            break

    return ok_response(
        hits,
        meta={
            "source": "search_index.json",
            "count": len(hits),
            "query_tokens": tokens,
        },
    )


# Phase B tools: build_attack_chain, get_defenses, kev_status. Each is a thin
# projection of the entity graph (plus kev_db.json and the shards); none
# carries a mapping of its own.

DEFAULT_CHAIN_LIMIT = 50
_NUM_SPLIT_RE = re.compile(r"(\d+)")


def _id_key(value: str) -> list:
    """Natural sort key so numbered ids order numerically, not lexically."""
    return [(0, int(p), "") if p.isdigit() else (1, 0, p) for p in _NUM_SPLIT_RE.split(value)]


def _bad_limit(limit: Any) -> Optional[dict]:
    if not isinstance(limit, int) or isinstance(limit, bool) or limit < 1:
        return error_response(ErrorCode.BAD_PARAM, "limit must be a positive integer")
    return None


def _resolve_typed(loader: IndexLoader, raw_id: Any, want_type: str, arg: str) -> "tuple[Optional[str], Optional[dict]]":
    """Resolve raw_id to a graph key of want_type. Returns (key, None) or
    (None, error envelope) for a bad, unknown, or wrongly typed id."""
    if not isinstance(raw_id, str) or not raw_id.strip():
        return None, error_response(ErrorCode.BAD_PARAM, f"{arg} must be a non-empty string")
    entity_id = normalize_entity_id(raw_id)
    key = loader.resolve_entity_key(entity_id)
    if key is None:
        return None, error_response(
            ErrorCode.NOT_FOUND,
            f"{want_type} {entity_id!r} not in entity graph",
            hint="Use search_threat_intel to find the id first.",
        )
    ttype = loader.entities[key].get("type")
    if ttype != want_type:
        return None, error_response(
            ErrorCode.INVALID_TYPE,
            f"{entity_id!r} is a {ttype}, not a {want_type}",
            hint=f"{arg} takes an ATT&CK technique id." if want_type == "technique" else None,
        )
    return key, None


def _name(loader: IndexLoader, eid: str) -> Any:
    ent = loader.entities.get(eid)
    return ent.get("name") if ent else None


def _capped(items: list, limit: int) -> list:
    return items[:limit]


# Provenance tiers (tip_intel.link_tiers.TIER_RANK): authoritative >
# official > derived > inferred. An element composed of several hops is only
# as strong as its weakest hop; an unknown tier ranks below inferred.
INHERITED_SOURCE = "TIP generator (CAPEC inherited from a CWE ChildOf ancestor)"
INHERITED_CWE_SOURCE = "TIP processor (CWE inherited as a ChildOf parent of an NVD-assigned CWE)"
UNVERIFIED_SOURCE = "TIP graph (CWE to CAPEC hop unverified: cwe_db.json unavailable)"
SHARD_TECHNIQUE_SOURCE = "shard (pipeline CAPEC→Technique enrichment)"
SHARD_DEFEND_SOURCE = "shard (pipeline Technique→D3FEND enrichment)"

Hop = tuple[Any, Any]  # (source, tier)


def _weakest(hops: list[Hop]) -> Hop:
    """The (source, tier) of the weakest hop; the first one wins a tie."""
    return min(hops, key=lambda h: TIER_RANK.get(h[1], -1) if isinstance(h[1], str) else -1)


def _kev_listed(entry: Optional[dict]) -> bool:
    """Whether a kev_db.json entry means "in the catalog". The catalog is
    membership, so an entry without inKEV counts as listed."""
    return entry is not None and bool(entry.get("inKEV", True))


def _kev_flag(loader: IndexLoader, cve_id: str, ent: Optional[dict]) -> bool:
    """KEV membership from kev_db.json when it is available, else the graph."""
    kev_db = loader.kev_db
    if kev_db is not None:
        return _kev_listed(kev_db.get(cve_id.upper()))
    return bool((ent or {}).get("kev"))


def _rels_to(loader: IndexLoader, eid: str, rel_type: str, back_rel: str) -> dict[str, Hop]:
    """Targets of eid's rel_type rels plus rel_type entities whose back_rel
    rels name eid, as target id -> weakest (source, tier) over both
    directions."""
    out: dict[str, Hop] = {}
    body = ((loader.entities.get(eid) or {}).get("rels") or {}).get(rel_type) or {}
    for tid in body.get("ids", []) or []:
        prov = link_provenance(body, tid)
        out[str(tid)] = (prov["source"], prov["tier"])
    for src_id, rtype, source, tier in loader.reverse_adjacency.get(eid, {}).get(rel_type, []):
        if rtype == back_rel:
            out[src_id] = _weakest([out[src_id], (source, tier)]) if src_id in out else (source, tier)
    return out


def _bare(ref: str) -> str:
    """Strip the prefix from a CWE or CAPEC id; cwe_db.json uses bare numbers."""
    return ref.split("-", 1)[1] if "-" in ref else ref


def build_attack_chain_impl(
    loader: IndexLoader, technique_id: str, limit: int = DEFAULT_CHAIN_LIMIT
) -> dict:
    """The CVEs the graph links to a technique, each explained by the CWE and
    CAPEC path that connects it, plus the technique's D3FEND defenses.

    The CVE set is exactly the technique's own cve rels. The CAPECs are those
    whose capec -> technique rel names the technique (the graph stores that
    edge on the CAPEC, so the loader's reverse adjacency finds it). For each
    CVE, via_cwes are its CWEs that link to one of those CAPECs the CVE
    itself credits and via_capecs the credited CAPECs reached; a CVE with no
    such CWE still appears, with empty via lists. cwes lists only the CWEs some returned CVE goes through.

    Every element carries the source and tier of its weakest hop. A CWE to
    CAPEC hop not in the CWE's own RelatedAttackPatterns (cwe_db.json) was
    inherited from a ChildOf ancestor by the generator: the CWE is flagged
    inherited and its tier is derived. CVEs are ordered KEV first, then CVSS
    descending, then id. Each list is capped at `limit`; meta.totals carries
    the uncapped counts.
    """
    bad = _bad_limit(limit)
    if bad is not None:
        return bad
    if not isinstance(technique_id, str) or not technique_id.strip():
        return error_response(ErrorCode.BAD_PARAM, "technique_id must be a non-empty string")
    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded
    key, err = _resolve_typed(loader, technique_id, "technique", "technique_id")
    if err is not None or key is None:
        return err or error_response(ErrorCode.NOT_FOUND, "technique not found")
    tech = loader.entities[key]
    related = loader.cwe_related_capecs

    # CAPECs whose capec -> technique rel names this technique.
    capecs: dict[str, dict] = {}
    for src_id, rel_type, source, tier in loader.reverse_adjacency.get(key, {}).get("capec", []):
        if rel_type == "technique" and src_id not in capecs:
            capecs[src_id] = {"id": src_id, "name": _name(loader, src_id), "source": source, "tier": tier}

    cwe_cache: dict[str, Optional[dict]] = {}

    def cwe_entry(cwe_id: str) -> Optional[dict]:
        """The chain element for a CWE, or None when it reaches no chain CAPEC."""
        if cwe_id in cwe_cache:
            return cwe_cache[cwe_id]
        links = _rels_to(loader, cwe_id, "capec", "cwe")
        hits = sorted((c for c in links if c in capecs), key=_id_key)
        entry: Optional[dict] = None
        if hits:
            inherited: Optional[bool]
            hops: list[Hop]
            if loader.inherited_links:
                # The index names the ancestor-inherited CAPECs itself (I29).
                cbody = ((loader.entities.get(cwe_id) or {}).get("rels") or {}).get("capec") or {}
                marked = {str(c) for c in cbody.get("inherited") or []}
                inherited_capecs = [c for c in hits if c in marked]
                inherited = bool(inherited_capecs)
                hops = [(INHERITED_SOURCE, "derived")] if inherited else []
            elif related is None:
                inherited, inherited_capecs = None, []
                hops = [(UNVERIFIED_SOURCE, "derived")]
            else:
                own = related.get(_bare(cwe_id), frozenset())
                inherited_capecs = [c for c in hits if _bare(c) not in own]
                inherited = bool(inherited_capecs)
                hops = [(INHERITED_SOURCE, "derived")] if inherited else []
            hops += [links[c] for c in hits]
            hops += [(capecs[c]["source"], capecs[c]["tier"]) for c in hits]
            source, tier = _weakest(hops)
            entry = {
                "id": cwe_id,
                "name": _name(loader, cwe_id),
                "via_capecs": hits,
                "inherited": inherited,
                "inherited_capecs": inherited_capecs,
                "source": source,
                "tier": tier,
            }
        cwe_cache[cwe_id] = entry
        return entry

    tbody = (tech.get("rels") or {}).get("cve") or {}
    own_cves = list(dict.fromkeys(str(c) for c in tbody.get("ids", []) or []))
    tech_inherited = {str(c) for c in tbody.get("inherited") or []}
    # I21 fields appear only on an index that carries per-link provenance.
    i21 = loader.link_provenance
    raw_link_prov = tbody.get("link_prov")
    per_link: dict = raw_link_prov if isinstance(raw_link_prov, dict) else {}

    cves: list[dict] = []
    cwes: dict[str, dict] = {}
    parent_cwes: set[str] = set()
    for cve_id in own_cves:
        ent = loader.entities.get(cve_id) or {}
        via_cwes: list[str] = []
        via_capecs: set[str] = set()
        inherited_cwes: list[str] = []
        # The technique -> CVE link itself (I21: per link). A CTID or
        # inferred link is labeled by its own source and tier; any CWE path
        # listed for it is supporting context, not what makes the link.
        link = link_provenance(tbody, cve_id)
        cve_side = link_provenance(((ent.get("rels") or {}).get("technique") or {}), key)
        hops = [(link["source"], link["tier"])]
        # The CAPECs the CVE itself credits. A CWE can reach a chain CAPEC
        # the CVE does not credit (a pillar CAPEC the processor dropped, say);
        # that CAPEC never explains the CVE. The filter always applies: a CVE
        # that credits no CAPEC (CVE-2021-40449 has none) gets no CWE path,
        # and its technique link stays labeled by its own source and tier.
        cve_capecs = set(_rels_to(loader, cve_id, "capec", "cve"))

        def credited(ce: dict) -> list[str]:
            return [c for c in ce["via_capecs"] if c in cve_capecs]

        cve_cwes = _rels_to(loader, cve_id, "cwe", "cve")
        for cwe_id in sorted(cve_cwes, key=_id_key):
            ce = cwe_entry(cwe_id)
            if ce is None or not credited(ce):
                continue
            via_cwes.append(cwe_id)
            via_capecs.update(credited(ce))
            cwes[cwe_id] = ce
            hops += [cve_cwes[cwe_id], (ce["source"], ce["tier"])]
        if not via_cwes:
            # No NVD-assigned CWE explains the CVE: fall back to its
            # inherited parent CWEs (I29), flagged and derived.
            for cwe_id in sorted((str(c) for c in ent.get("cwe_inherited") or []), key=_id_key):
                ce = cwe_entry(cwe_id)
                if ce is None or not credited(ce):
                    continue
                via_cwes.append(cwe_id)
                inherited_cwes.append(cwe_id)
                via_capecs.update(credited(ce))
                cwes[cwe_id] = ce
                parent_cwes.add(cwe_id)
                hops += [(INHERITED_CWE_SOURCE, "derived"), (ce["source"], ce["tier"])]
        source, tier = (link["source"], link["tier"]) if cve_id in per_link else _weakest(hops)
        element = {
            "id": cve_id,
            "name": ent.get("name"),
            "kev": _kev_flag(loader, cve_id, ent),
            "cvss_score": ent.get("cvss_score"),
            "severity": ent.get("severity"),
            "via_cwes": via_cwes,
            "via_capecs": sorted(via_capecs, key=_id_key),
            "source": source,
            "tier": tier,
        }
        if i21:
            # Additive (I21): the provenance of the technique -> CVE link.
            element["link_source"] = link["source"]
            element["link_tier"] = link["tier"]
            for extra in LINK_EXTRA_FIELDS:
                value = link.get(extra, cve_side.get(extra) if cve_side.get("tier") == link["tier"] else None)
                if value is not None:
                    element[extra] = value
        # Additive (I29), present only when true.
        if inherited_cwes:
            element["inherited_cwes"] = inherited_cwes
        if cve_id in tech_inherited:
            element["inherited"] = True
        cves.append(element)
    for cwe_id in parent_cwes:
        # Some returned CVE is explained through this CWE as an inherited
        # parent; each such CVE names it in inherited_cwes.
        cwes[cwe_id]["inherited_parent"] = True

    defenses = [
        {"id": did, "name": _name(loader, did), "source": source, "tier": tier}
        for did, source, tier in _technique_defenses(loader, key)
    ]

    capec_list = sorted(capecs.values(), key=lambda c: _id_key(c["id"]))
    cwe_list = sorted(cwes.values(), key=lambda c: _id_key(c["id"]))
    cve_list = sorted(
        cves,
        key=lambda c: (
            not c["kev"],
            c["cvss_score"] is None,
            -(c["cvss_score"] or 0),
            _id_key(c["id"]),
        ),
    )
    defense_list = sorted(defenses, key=lambda d: _id_key(d["id"]))
    unexplained = sum(1 for c in cve_list if not c["via_cwes"])
    totals = {
        "capecs": len(capec_list),
        "cwes": len(cwe_list),
        "cves": len(cve_list),
        "defenses": len(defense_list),
    }
    meta: dict = {
        "source": "entity_index.json",
        "walk": (
            "cves: the technique's own cve rels; each explained by cve -> cwe -> "
            "capec -> technique; defenses: technique -> defend"
            + (". A CVE linked by MITRE CTID (official) or by inference (inferred) is labeled by that link."
               if i21 else "")
        ),
        "totals": totals,
        "cves_without_path": unexplained,
        "limit": limit,
        "truncated": any(n > limit for n in totals.values()),
    }
    if i21:
        meta["link_tiers"] = {t: sum(1 for c in cve_list if c["link_tier"] == t)
                              for t in sorted({c["link_tier"] for c in cve_list if isinstance(c["link_tier"], str)})}
    if related is None and not loader.inherited_links:
        meta["cwe_db_note"] = (
            "cwe_db.json unavailable, so CWE to CAPEC hops cannot be checked against "
            "each CWE's own RelatedAttackPatterns; they are marked unverified and derived."
        )
    if not capec_list:
        note = (
            f"No CAPEC pattern maps to {key} in the TIP graph, so no weakness path can "
            "be derived from it."
        )
        n_ctid = sum(1 for c in cve_list if c["id"] in per_link and c.get("link_source") == CTID_SOURCE)
        n_inf = sum(1 for c in cve_list if c["id"] in per_link and c.get("link_tier") == INFERRED_TIER)
        if cve_list and (n_ctid or n_inf):
            # I21: these CVEs are linked by a stated or inferred mapping, not
            # a weakness path, so a missing CAPEC is not a data gap for them.
            parts = []
            if n_ctid:
                parts.append(f"{n_ctid} MITRE CTID analyst mapping{'s' if n_ctid != 1 else ''}")
            if n_inf:
                parts.append(f"{n_inf} inferred from the CVSS vector")
            rest = len(cve_list) - n_ctid - n_inf
            if rest:
                parts.append(f"{rest} listed without a path")
            note += f" Its {len(cve_list)} linked CVEs come from " + ", ".join(parts) + "."
        elif cve_list:
            note += f" Its {len(cve_list)} linked CVEs are listed without a CAPEC or CWE path."
        meta["note"] = note + " Defenses come from the technique's own D3FEND mappings."
    elif not cve_list:
        meta["note"] = f"No CVE in the TIP graph is linked to {key}."
    elif not cwe_list:
        meta["note"] = (
            f"CAPEC patterns map to {key}, but no CWE on its linked CVEs reaches those "
            "patterns, so its CVEs are listed with no CWE path."
        )
    elif unexplained:
        meta["note"] = (
            f"{unexplained} of the {len(cve_list)} CVEs linked to {key} have no CWE path "
            "to its CAPEC patterns; their via lists are empty."
        )
    returned_cves = _capped(cve_list, limit)
    # The CWEs shown are those some returned CVE is explained through, so a
    # limit never leaves a CWE no returned CVE uses. totals keep the full count.
    used_cwes = {w for c in returned_cves for w in c["via_cwes"]}
    data = {
        "technique": {"id": key, "name": tech.get("name")},
        "capecs": _capped(capec_list, limit),
        "cwes": _capped([c for c in cwe_list if c["id"] in used_cwes], limit),
        "cves": returned_cves,
        "defenses": _capped(defense_list, limit),
    }
    return ok_response(data, meta=meta)


def _defend_verbs(payload: dict) -> dict:
    """D3FEND relationship verbs from a shard payload, keyed by D3FEND id and
    by fragment name (graphs have used both as the entity id)."""
    out = dict(cve_blocks.defend_semantics(payload))
    for defend in payload.get("DEFEND", []) or []:
        if isinstance(defend, dict) and defend.get("d3fend_fragment") and defend.get("id"):
            sem = out.get(str(defend["id"]))
            if sem:
                out.setdefault(str(defend["d3fend_fragment"]), sem)
    return out


def _technique_defenses(loader: IndexLoader, tech_id: str) -> list[tuple[str, Any, Any]]:
    """(defend id, source, tier) for a technique over forward and reverse
    edges, keeping the weaker provenance when both directions exist."""
    links = _rels_to(loader, tech_id, "defend", "technique")
    return [(did, hop[0], hop[1]) for did, hop in links.items()]


def get_defenses_impl(
    loader: IndexLoader,
    technique_id: Any = None,
    cve_id: Any = None,
) -> dict:
    """D3FEND defenses for exactly one of technique_id or cve_id.

    For a technique: its D3FEND mappings with their own provenance. For a
    CVE: the defenses of each ATT&CK technique the CVE maps to, each naming
    the techniques it was reached through (via_techniques), plus any defense
    only on the CVE's own defend rels (via_techniques empty). A CVE-side
    defense carries the weakest tier of CVE -> technique and technique ->
    D3FEND (and of the CVE's own rel to it), and mapping_source names that
    composed path. The D3FEND relationship verb is added when the CVE's
    shard carries one.
        Arguments arrive from MCP clients unvalidated, hence Any: a non-string is
    bad_param.
    """
    for arg in (technique_id, cve_id):
        if arg is not None and not isinstance(arg, str):
            return error_response(ErrorCode.BAD_PARAM, "technique_id and cve_id must be strings")
    given = [a for a in (technique_id, cve_id) if a is not None and a.strip()]
    if len(given) != 1:
        return error_response(
            ErrorCode.BAD_PARAM,
            "pass exactly one of technique_id or cve_id",
        )
    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded

    if technique_id is not None and technique_id.strip():
        key, err = _resolve_typed(loader, technique_id, "technique", "technique_id")
        if err is not None or key is None:
            return err or error_response(ErrorCode.NOT_FOUND, "technique not found")
        defs = [
            {
                "id": did,
                "name": _name(loader, did),
                "mapping_source": source,
                "tier": tier,
                "via_techniques": [key],
            }
            for did, source, tier in _technique_defenses(loader, key)
        ]
        defs.sort(key=lambda d: _id_key(d["id"]))
        return ok_response(
            defs,
            meta={"source": "entity_index.json", "query": {"technique_id": key}, "count": len(defs)},
        )

    if not isinstance(cve_id, str) or not _CVE_ID_RE.match(cve_id.strip()):
        return error_response(
            ErrorCode.BAD_PARAM,
            f"cve_id {cve_id!r} is not a valid CVE id",
            hint="Expected CVE-YYYY-NNNN.",
        )
    cid = normalize_entity_id(cve_id)
    meta: dict = {"query": {"cve_id": cid}}

    # (technique id, source, tier, inherited) of each CVE -> technique hop,
    # and (defend id, source, tier, inherited) of the CVE's own defend rels.
    techniques: list[tuple[str, Any, Any, bool]] = []
    own: list[tuple[str, Any, Any, bool]] = []
    # Technique id -> the provenance of the CVE -> technique link (I21).
    tech_links: dict[str, dict] = {}
    payload: Optional[dict] = None
    key = loader.resolve_entity_key(cid)
    if key is not None:
        cid = key
        rels = loader.entities[key].get("rels") or {}
        tbody = rels.get("technique") or {}
        tinh = {str(t) for t in tbody.get("inherited") or []}
        for t in tbody.get("ids", []) or []:
            prov = link_provenance(tbody, t)
            techniques.append((str(t), prov["source"], prov["tier"], str(t) in tinh))
            tech_links[str(t)] = prov
        dbody = rels.get("defend") or {}
        dinh = {str(d) for d in dbody.get("inherited") or []}
        for d in dbody.get("ids", []) or []:
            prov = link_provenance(dbody, d)
            own.append((str(d), prov["source"], prov["tier"], str(d) in dinh))
        meta["source"] = "entity_index.json"
    try:
        shard_hit = loader.find_cve_in_shards(cid)
    except ShardReadError as exc:
        if key is None:
            return _shard_error(exc)
        shard_hit = None
        meta["shard_error"] = str(exc)
    if shard_hit is not None:
        payload = shard_hit[0]
        if key is None:
            meta["source"] = "shard"
            meta["shard"] = shard_hit[1]
            for rel in _shard_rels(payload):
                inh = bool(rel.get("inherited"))
                if rel["rel_type"] == "technique":
                    # CTID and inferred rels carry their own tier (I21).
                    prov = {"source": rel["source"], "tier": rel["tier"]} if rel.get("tier") \
                        else {"source": SHARD_TECHNIQUE_SOURCE, "tier": "derived"}
                    prov.update({k: rel[k] for k in LINK_EXTRA_FIELDS if rel.get(k) is not None})
                    techniques.append((rel["target_id"], prov["source"], prov["tier"], inh))
                    tech_links[rel["target_id"]] = prov
                elif rel["rel_type"] == "defend":
                    own.append((rel["target_id"], SHARD_DEFEND_SOURCE, "derived", inh))
    if key is None and shard_hit is None:
        return _not_found(loader, cid)

    verbs = _defend_verbs(payload) if payload else {}
    i21_data = loader.link_provenance if key is not None else bool(
        payload and (CTID_FIELD in payload or INFERRED_FIELD in payload))
    out: dict[str, dict] = {}
    hops: dict[str, list[Hop]] = {}
    paths: dict[str, list[str]] = {}
    # Defenses reached by at least one direct link, and by an inherited one.
    reached_direct: set[str] = set()
    reached_inherited: set[str] = set()

    def entry(did: str) -> dict:
        if did not in out:
            out[did] = {
                "id": did,
                "name": _name(loader, did) or (verbs.get(did) or {}).get("name"),
                "via_techniques": [],
            }
            if (verbs.get(did) or {}).get("relationship") is not None:
                out[did]["relationship"] = verbs[did]["relationship"]
            hops[did], paths[did] = [], []
        return out[did]

    for tech_id, tsource, ttier, tinherited in techniques:
        for did, dsource, dtier in _technique_defenses(loader, tech_id):
            e = entry(did)
            (reached_inherited if tinherited else reached_direct).add(did)
            if tech_id not in e["via_techniques"]:
                e["via_techniques"].append(tech_id)
            hops[did] += [(tsource, ttier), (dsource, dtier)]
            if tsource == CTID_SOURCE:
                # I21: CTID mapped the technique, D3FEND the defense; that
                # the defense counters this CVE is a composition nobody
                # stated, so it is derived, as in the index.
                hops[did].append((CTID_DEFEND_SOURCE, "derived"))
            path = f"CVE→technique: {tsource}; technique→D3FEND: {dsource}"
            if tsource == CTID_SOURCE:
                path += f" ({CTID_DEFEND_SOURCE}: derived)"
            if path not in paths[did]:
                paths[did].append(path)
    for did, source, tier, dinherited in own:
        entry(did)
        (reached_inherited if dinherited else reached_direct).add(did)
        hops[did].append((source, tier))
        if not paths[did]:
            paths[did].append(str(source))

    for did, e in out.items():
        e["mapping_source"] = " | ".join(paths[did])
        e["tier"] = _weakest(hops[did])[1]
        # Additive (I21): the CVE -> technique link behind each via technique,
        # only for I21 data, so older data answers exactly as before.
        if i21_data:
            e["technique_links"] = [
                {"id": t, **{k: v for k, v in tech_links[t].items() if k != "comment"}}
                for t in e["via_techniques"] if t in tech_links
            ]
        # Additive (I29): reached only through an inherited parent CWE.
        if did in reached_inherited and did not in reached_direct:
            e["inherited"] = True

    defs = sorted(out.values(), key=lambda d: _id_key(d["id"]))
    meta["count"] = len(defs)
    meta["techniques"] = list(dict.fromkeys(t[0] for t in techniques))
    meta["path"] = "cve -> technique -> defend; each defense carries the weakest tier on its path"
    if not techniques:
        meta["note"] = f"{cid} maps to no ATT&CK technique, so only its own D3FEND rels are listed."
    return ok_response(defs, meta=meta)


_KEV_FIELDS = (
    ("date_added", "dateAdded"),
    ("due_date", "dueDate"),
    ("known_ransomware_campaign_use", "knownRansomwareCampaignUse"),
    ("required_action", "requiredAction"),
    ("vendor_project", "vendorProject"),
    ("product", "product"),
)


def kev_status_impl(loader: IndexLoader, cve_id: str) -> dict:
    """CISA KEV status for a CVE, plus its SSVC decision when known.

    KEV membership and detail come from kev_db.json (the CISA catalog), so a
    KEV CVE outside the curated graph still reports in_kev true. When
    kev_db.json is unavailable the entity graph's kev flag is used and meta
    says so. SSVC comes from the entity record, else the CVE's shard.
    """
    if not isinstance(cve_id, str) or not _CVE_ID_RE.match(cve_id.strip()):
        return error_response(
            ErrorCode.BAD_PARAM,
            f"cve_id {cve_id!r} is not a valid CVE id",
            hint="Expected CVE-YYYY-NNNN.",
        )
    not_loaded = _ensure_loaded(loader)
    if not_loaded is not None:
        return not_loaded
    cid = normalize_entity_id(cve_id)
    meta: dict = {}

    key = loader.resolve_entity_key(cid)
    ent = loader.entities[key] if key is not None else None
    payload: Optional[dict] = None
    try:
        hit = loader.find_cve_in_shards(cid)
    except ShardReadError as exc:
        hit = None
        meta["shard_error"] = str(exc)
    if hit is not None:
        payload = hit[0]

    kev_db = loader.kev_db
    detail: Optional[dict]
    if kev_db is not None:
        entry = kev_db.get(cid)
        detail = entry if _kev_listed(entry) else None
        meta["kev_source"] = "kev_db.json"
    else:
        detail = (ent or {}).get("kev_detail") or (cve_blocks.kev_detail(payload) if payload else None)
        in_graph_kev = bool((ent or {}).get("kev")) or detail is not None
        if in_graph_kev and detail is None:
            detail = {}
        meta["kev_source"] = "entity_index.json" if ent is not None else ("shard" if payload else None)
        meta["note"] = "kev_db.json unavailable; KEV status taken from the entity graph or shard."

    in_kev: Optional[bool] = detail is not None
    if kev_db is not None:
        if cid in loader.kev_malformed:
            meta["warnings"] = [
                f"kev_db.json entry for {cid} is not an object; treated as listed with no details."
            ]
    elif ent is None and payload is None:
        # Catalog, entity and shard are all unavailable: unknown, not "no".
        in_kev = None
    data: dict = {"cve_id": cid, "in_kev": in_kev}
    for out_key, src_key in _KEV_FIELDS:
        data[out_key] = (detail or {}).get(src_key)

    ssvc = (ent or {}).get("ssvc")
    ssvc_source: Optional[str] = "entity_index.json" if ssvc else None
    if not ssvc and payload is not None:
        ssvc = cve_blocks.ssvc_block(payload)
        ssvc_source = "shard" if ssvc else None
    data["ssvc"] = ssvc or None
    meta["ssvc_source"] = ssvc_source
    if (ent or {}).get("epss"):
        weekly, weekly_source = (ent or {}).get("epss"), "entity_index.json"
    elif payload is not None:
        weekly, weekly_source = cve_blocks.epss_block(payload), "shard"
    else:
        weekly, weekly_source = None, None
    data["epss"], meta["epss_source"] = _resolve_epss(loader, cid, weekly, weekly_source)
    meta["in_entity_graph"] = ent is not None
    if ent is None and payload is None:
        meta.setdefault(
            "note",
            f"{cid} is not in the entity graph or the shards; KEV status is from the catalog only.",
        )
    return ok_response(data, meta=meta)


# I8: recent change events from changes.json.gz. Read-only; the pipeline
# writes the log. Kept in step with tip.core.change_log.EVENT_TYPES by test.
CHANGE_EVENT_TYPES = (
    "kev_added",
    "kev_removed",
    "kev_changed",
    "ssvc_exploitation_changed",
    "epss_jump",
    "cvss_changed",
    "curated_added",
    "curated_removed",
)
DEFAULT_CHANGES_LIMIT = 50
_RELATED_ID_KEYS = ("cwe", "technique", "apt_group")


def _event_touches(ev: dict, want: str) -> bool:
    """True when the event's CVE or any related id, vendor, or product is
    ``want`` (compared case-insensitively)."""
    if ev["cve"].lower() == want:
        return True
    related = ev.get("related") or {}
    for key in ("vendor", "product"):
        if isinstance(related.get(key), str) and related[key].strip().lower() == want:
            return True
    for key in _RELATED_ID_KEYS:
        ids = related.get(key)
        if isinstance(ids, list) and any(isinstance(i, str) and i.lower() == want for i in ids):
            return True
    return False


def recent_changes_impl(
    loader: IndexLoader,
    entity_id: Optional[str] = None,
    type: Optional[str] = None,
    limit: int = DEFAULT_CHANGES_LIMIT,
) -> dict:
    """Recent change events, newest first, optionally only those touching
    entity_id and only of one event type. A missing or unreadable log is ok
    with no events and meta.note saying why, as kev_status does without
    kev_db.json."""
    if entity_id is not None and (not isinstance(entity_id, str) or not entity_id.strip()):
        return error_response(ErrorCode.BAD_PARAM, "entity_id must be a non-empty string when given")
    if type is not None and type not in CHANGE_EVENT_TYPES:
        return error_response(
            ErrorCode.BAD_PARAM,
            f"type {type!r} is not a change event type",
            hint="One of: " + ", ".join(CHANGE_EVENT_TYPES) + ".",
        )
    bad = _bad_limit(limit)
    if bad is not None:
        return bad

    log = loader.changes
    meta: dict = {"source": "changes.json.gz", "limit": limit}
    if log is None:
        meta.update(count=0, total=0, note=f"No change log: {loader.changes_error}.")
        return ok_response({"events": []}, meta=meta)
    events = log["events"]
    if type is not None:
        events = [e for e in events if e["type"] == type]
    if entity_id is not None:
        want = normalize_entity_id(entity_id).lower()
        events = [e for e in events if _event_touches(e, want)]
    meta.update(
        count=min(len(events), limit), total=len(events),
        since=log["since"], window_days=log["window_days"],
    )
    if log.get("truncated"):
        meta["truncated"] = log["truncated"]
        meta["truncated_through"] = log.get("truncated_through")
        meta["note"] = (
            f"The log hit its event cap: {log['truncated']} older events on or before "
            f"{log.get('truncated_through')} were dropped."
        )
    return ok_response({"events": _capped(events, limit)}, meta=meta)
