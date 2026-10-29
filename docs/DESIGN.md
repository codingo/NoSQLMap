# NoSQLMap 1.0: research and design

## 1. Where the old code stands (0.7)

- Python 2.7 only: `print` statements, `urllib2`, `raw_input`, `except X, e`.
- Detection is a single request per payload, judged by response length
  (`delta >= 100` bytes means "vulnerable"). It has no baseline stability check, no
  true/false pair confirmation and no handling of dynamic content, so false
  positives and false negatives are both common.
- Injection points: GET query string and form POST only. No JSON body, cookies,
  headers or Burp request files.
- Extraction: only a partial `$where`-based DB name walk. No field dumping.
- Interactive menus everywhere; `--attack` CLI mode is thin.
- Dependencies are pinned to 2014-era versions (`pymongo==2.7.2`).

## 2. Research notes

### Target landscape (2026)
- **MongoDB 8.x** still runs `$where`, `$function` and `$accumulator`, but they are
  deprecated and log a warning. They are fully disabled when the server runs with
  `--noscripting` / `security.javascriptEnabled: false`. A modern tool therefore
  cannot rely on JS injection. Operator injection and `$expr` must be first class.
- **`$expr` + aggregation operators** run without the JS engine. They can read *any*
  field of the current document (`"$password"`) and even enumerate field names
  (`$objectToArray: "$$ROOT"`). This gives JS-free blind extraction of arbitrary
  fields. None of the existing open-source tools do this.
- **Mongoose** CVE-2024-53900 / CVE-2025-23061: `$where` inside `populate().match`
  (and nested under `$or`) is evaluated by `sift` in the Node process, so it works
  even with `--noscripting`. Payloads should nest `$where` under `$or`/`$and` too.
- **Aggregation pipeline injection** (`$lookup`, `$unionWith`) reads other
  collections when the app forwards user-controlled pipeline stages.
- **ORM operator injection** (Prisma and similar): the same `{field: {op: value}}` shape
  is accepted by SQL-backed ORMs, so operator payloads are not Mongo-only.
- **Body parsers**: Express `qs` and PHP both turn `a[$ne]=x` into `{a: {$ne: x}}`.
  Many JSON APIs also accept form bodies and many form endpoints accept JSON.
  Switching content type is a high-yield, low-risk test.

### Existing tools
- **Charlie-belmer/nosqli** (Go): error, boolean and timing detection for Mongo. No
  extraction, last pushed in 2021.
- **NoSQLMap 0.7**: see above.
- **Burp scanner checks / one-off scripts**: `$regex` char-by-char brute force,
  roughly 60–90 requests per character.

### What sqlmap does well (and we copy)
- Establishes **page stability**: fetches the original page several times, marks
  dynamic lines and removes them before comparing.
- **Boolean oracle** compares with a ratio (difflib `SequenceMatcher`). A finding
  needs a TRUE and a FALSE payload that disagree, re-confirmed with fresh random
  values to rule out flukes.
- **Time-based oracle** is statistical: the threshold is `mean + 7*stdev` of the
  normal response times (with a floor), and every positive is re-verified.
- **Bisection extraction**: about 7 requests per character instead of roughly 95.
- Session file and resume, `--batch`, `--level`/`--risk`, tamper scripts,
  `-r` Burp requests, `--proxy`, `--string`/`--not-string`/`--code` overrides.

## 3. Design

### Package layout
```
src/nosqlmap/
  cli.py            typer app: web / db / scan subcommands
  config.py         Options dataclass shared by all modules
  http.py           httpx client wrapper: proxy, delay, retries, timing, tamper
  request.py        Target model; parse -u/--data/-r; injection point discovery
  compare.py        baseline, dynamic-content removal, similarity oracle
  payloads.py       payload catalogue (operator, js, expr, time, error probes)
  errors.py         DBMS / framework error signatures for detection and fingerprint
  detect.py         runs detection techniques per injection point
  extract.py        blind extraction engines (regex / $expr / $where)
  tamper.py         payload/request transformations
  session.py        sqlite session store (resume)
  report.py         rich console output + JSON report
  db/mongo.py       direct MongoDB attacks (unauth access, enum, dump, hashes)
  db/couch.py       direct CouchDB attacks
  db/crack.py       hash cracking (Mongo MONGODB-CR/SCRAM, CouchDB PBKDF2)
  scan.py           async mass scan of CIDR ranges for exposed NoSQL services
```

### Injection points
Each point has a **location** (query, form, json, cookie, header, path marker `*`)
and a **capability**:
- `object`: can carry a real object. This covers JSON bodies and bracket syntax in
  query, form and cookie values (`a[$ne]=x`). Operator and `$expr` payloads go here.
- `string`: can only carry a string. Only syntax-breaking payloads (JS `$where`
  string concatenation) are possible here.

Top-level operator keys (`$where`, `$expr`, `$or`) are injected as *sibling*
keys of the original parameters: `{"user": "...", "$where": "..."}` in JSON, or
`$where=...` in form and query strings.

### Techniques (`--technique`, default `BET`)
| Letter | Technique | Notes |
|---|---|---|
| B | Boolean blind | operator pairs (`$ne`/`$eq`, `$regex .*`/`^rand$`, `$gt ""`/`$gt "￿"`, `$exists`, `$in`/`$nin`), `$expr`, JS concat (`' \|\| 'a'=='a` / `' && 'a'=='b`), `$where` (truthy/falsy) |
| E | Error based | type-confusion probes (`[$regex]=(`, `[$foo]=1`, quote breaking) matched against the signature DB, which also fingerprints the backend |
| T | Time based | `$where` busy loop, statistical threshold, re-verified. Needs `--risk 2` |

Every boolean finding must pass:
1. TRUE response ≉ FALSE response.
2. TRUE response is stable on repeat.
3. A second TRUE/FALSE pair built with fresh random values reproduces the result.

### Extraction (`--dump`, `--fields`, `--count`)
Engines, picked automatically by what detection confirmed:
1. **`$regex` on the injected field**: dumps the values of the injected parameter's
   own field. Each character costs about 7 requests (char-class bisection over the
   printable set). Length is found by bisection on `^.{n,}$`. Rows are walked by
   adding `$nin: [already found]`.
2. **`$expr`/`$regexMatch` on any field**: dumps *other* fields (for example `password`
   while injecting into `username`), and lists field names via `$objectToArray`.
   Works with JS disabled.
3. **`$where` JavaScript**: the same capabilities through `this[field]` and
   `Object.keys(this)`, for string-context injection where only JS is possible.
   It can drive either the boolean or the time oracle.

### Unified extraction primitive
Every engine implements one question: does the target value match `^body($)?`.
Regex syntax comes from a dialect: PCRE for MongoDB and CouchDB/Erlang, JavaScript
for `$where` (BMP only, `\uXXXX`), and Lucene (implicitly anchored, backslash escapes).
On top of that primitive sit three readers:
- **Pinned** (a single document, pinned by `_id`): length by bisection, then all
  positions in parallel.
- **Prefix** (any matching document may answer): grows a prefix so answers stay
  consistent. Used for row enumeration, with exclusion via `$nin`, a lookahead or `NOT`.
- **Charset cascade**: one or two requests check whether a value is entirely hex or
  digits. If it is, each character costs 4 requests instead of 7.

Engines that cannot pin documents (regex, field, lucene) are *keyed*. Rows are values
of a key field (`_id` on CouchDB, otherwise username/email/...), and the other
fields are read with the key pinned. Numbers are read with range bisection where
the engine can compare numbers (Lucene ranges, `$gte` in JSON bodies).

### Field names over bracket syntax (qs depth 5)
`$getField`/`$objectToArray` paths are too deep for `qs`. The form/query path
compares `{k, v}` pairs from `$objectToArray: $$ROOT` against `{k: probe}` with
`$gte`. BSON compares objects field by field, so this bisects the key name:
`$expr[$gte][0][$arrayElemAt][1][$toInt]=i` stays within depth 5. The result is
the largest key name at each position across the matching documents, which is
exact for collections with a uniform schema.

### Document shapes
- **Per-document schema.** After the first document, each document's key list is checked with one request: `$reduce`-joined `$objectToArray` keys in JSON, `Object.keys(this).join()` in JS, or 2k+1 `{k}` comparisons over bracket syntax. When it differs, that document's keys are listed again. The output columns are the union.
- **Types (`$expr`).** `$type` is bisected over the BSON type names (about 5 requests). Objects recurse through `$getField` (JSON) or dotted paths (bracket). Arrays use `$size` (guarded with `$isArray`, because `$expr` runs on every candidate document and `$size` errors on non-arrays) and `$arrayElemAt`. Values come back as JSON.
- **Bracket-syntax pinning.** `$concat` with `_id` costs two levels of depth. When the injected parameter's own value is unique (checked with `$ne` on `_id`), sending that value as the parameter pins the document for free. That leaves enough depth for key comparison (`$objectToArray`) and for `$expr[$regexMatch][input][$arrayElemAt][1][$toInt]` (exactly depth 5).
- **JSON twin.** Form values are strings, and Mango/MongoDB never compare strings with numbers. When a form endpoint also accepts JSON, which is verified with an `_id $exists` true/false pair, numeric bisection goes through JSON bodies.

### Elasticsearch specifics
- Field names: `_exists_:prefix\*` (escaped `*`; `?` is not supported in field patterns). Patterns that could reach metadata fields such as `_doc_count` raise errors, so the character set is learned per first letter with `r\*c\*`, and that subtree is walked.
- Text vs keyword: `.keyword` subfields are preferred. Otherwise the token set is enumerated, excluding found tokens with Lucene regexp complement (`(re)&~(a|b)`), and ordered with phrase queries (`"a b"`).
- Dates: bare numbers in a date range are parsed as *years*, so epoch milliseconds are bisected but sent as ISO-8601 strings.

### Time-based tuning
Server-side JS runs once per document, so the sleep payload uses a fresh global
(`globalThis.__nXXXX`) and sleeps once per query. After detection, the engine tries
delays of 0.25, 0.5, 1 and 2 s, never going below 8σ of the baseline jitter. It keeps
the smallest delay that passes three TRUE/FALSE rounds. Each value read is verified
with an exact-match question. On failure the delay doubles and the value is read again.

### Combined parameters
Login forms often need every field wildcarded at once. When only the combined test
succeeds, each parameter is dropped in turn and the TRUE/FALSE pair is re-checked.
Parameters whose removal changes nothing (CSRF tokens, submit buttons, sort options)
are left out of the finding, so the report blames the right fields and `--dump` keys
rows by a real field.

### WAF / IPS
After calibration, one hostile request is sent (the original plus `x[$ne]=1`, a JS
breakout and `$where`). A blocked probe (403/406/419/429/501/503 that the baseline
did not return, or a timeout) is named from header, cookie and block-page signatures.
Then every tamper script is tried on the same probe and a working one is offered.
During the scan, a monitor counts blocked responses and warns once when more than 30%
of them are blocked. The chosen tampers are stored in the session.

### Sessions
One SQLite file per target, keyed by method, URL and parameter *names*. It stores
findings (payloads, the TRUE/FALSE reference pages, dynamic-content shapes, timing
samples), the tuned delay, document ids, field lists, completed values and the
partial state of the value being read (length and known characters, or the prefix).

### Comparison oracle
- Baseline is fetched 3 times. Lines that differ between fetches are dynamic and
  get stripped.
- Signals: status code, redirect `Location`, `Set-Cookie` names, cleaned body
  length, and a `SequenceMatcher` ratio on the cleaned text.
- User overrides: `--string`, `--not-string`, `--regexp`, `--code`, `--text-only`.

### Safety
- `--risk 1` (default) sends no JS loops and no writes.
- `--risk 2` adds time-based payloads (short busy loops, 1–5 s).
- `--risk 3` adds heavier JS payloads.
- Nothing ever writes to the target database during web testing.
