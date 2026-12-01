<p align="center">
  <a href="https://query.farm">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/logo/wordmark-dark.svg">
      <img src="https://query.farm/media-kit/logo/wordmark-light.svg" alt="Query.Farm" width="300">
    </picture>
  </a>
</p>

<h1 align="center">Detect, Redact & Anonymize PII in DuckDB</h1>

<p align="center">
  <a href="https://github.com/Query-farm/vgi-pii/actions/workflows/ci.yml"><img src="https://github.com/Query-farm/vgi-pii/actions/workflows/ci.yml/badge.svg?branch=main" alt="CI"></a>
  <a href="https://github.com/Query-farm/vgi-pii/releases/latest"><img src="https://img.shields.io/github/v/release/Query-farm/vgi-pii?sort=semver&color=45632F" alt="Latest release"></a>
  <a href="https://query.farm/products/orchard/connectors/pii/"><img src="https://img.shields.io/badge/docs-Orchard-D9A441" alt="Documentation on Orchard"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/shields/vgi-worker.svg" alt="vgi worker: query.farm" height="20"></a>
</p>

<p align="center"><b>vgi-pii</b> · a <a href="https://query.farm/vgi/">VGI</a> worker by <a href="https://query.farm">Query.Farm</a></p>

A [VGI](https://query.farm) worker that brings **PII detection and redaction**
into DuckDB/SQL. It finds and removes personally-identifiable information —
names, emails, phone numbers, credit cards, SSNs, locations, and more — from
free text, as plain SQL functions, backed by
[Microsoft Presidio](https://microsoft.github.io/presidio/) (analyzer +
anonymizer) and a pinned [spaCy](https://spacy.io/) model.

<p align="center">
  <a href="https://query.farm/products/orchard/connectors/pii/">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://query.farm/media-kit/products/orchard/orchard-banner-dark.png">
      <img src="https://query.farm/media-kit/products/orchard/orchard-banner-light.png" alt="Documentation and hosting on Orchard: every function and table with runnable examples; run it yourself or let Query.Farm host it" width="640">
    </picture>
  </a>
</p>

## Quick start

```sql
SET allow_extension_repositories = 'allowed';

CREATE EXTENSION REPOSITORY IF NOT EXISTS query_farm
    WITH PREFIX 'https://duckdb-extensions.query.farm';

INSTALL vgi FROM query_farm;
LOAD vgi FROM query_farm;

ATTACH 'pii' AS pii (
  TYPE vgi,
  LOCATION 'uvx --from git+https://github.com/Query-farm/vgi-pii@v0.5.0 vgi-pii-worker'
);

-- Flag whether text contains any PII (a boolean predicate for filtering).
SELECT pii.main.has_pii('Call John Smith at john@example.com');

-- Replace each PII entity with a <TYPE> tag naming its kind.
SELECT pii.main.redact('Call John Smith at john@example.com');

-- Mask each PII entity's characters with '*'.
SELECT pii.main.anonymize('Call John Smith at john@example.com');
```

## Documentation

- **[Orchard: Detect, Redact & Anonymize PII](https://query.farm/products/orchard/connectors/pii/)**: every function and table, with examples you can run, and setup for each way to run the worker (release binary, signed Docker image, or your own server).
- [Catalog reference](https://query.farm/products/orchard/connectors/pii/#catalog): the full list of functions and tables with their arguments and columns.
- [Executed notebooks](notebooks/README.md): worked analyses using the published worker.
- [What is VGI?](https://query.farm/vgi/): the protocol that connects workers like this one to DuckDB.

<p align="center">
  <a href="https://query.farm/vgi/"><img src="https://query.farm/media-kit/products/vgi/vgi-logo.png" alt="VGI: Vector Gateway Interface" width="160"></a>
</p>

## License

MIT, see [LICENSE](LICENSE). Written by [Query.Farm](https://query.farm).

Copyright 2026 Query Farm LLC - https://query.farm
