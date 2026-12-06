# Repository Scope and Reproducibility

ZeroTrust RAG AI - Project 63 / 86

This repository contains selected modular Python
source code, synthetic documents, security tests,
CI configuration and laboratory evaluation evidence.

## Independently executable scope

The standalone security unit-test suite can be
executed using requirements-ci.txt.

    python -m pip install -r requirements-ci.txt
    python -m pytest tests/test_phase9_unit.py -v

## Runtime-dependent scope

The full integration suite depends on the original
Colab runtime initialization, model loading, vector
index initialization and isolated NeMo worker.

The original notebook is intentionally private.

The selected source files do not constitute a fully
self-contained production application.

## Docker and GitHub Actions

Docker configuration and GitHub Actions workflows
have been created.

The isolated local CI unit suite passed 161/161 tests.

Actual Docker execution and remote GitHub Actions
execution have not yet been verified.

## Data

All corporate documents and identities are synthetic.

The application has not been deployed to production.

## Security

The exported package is screened for known runtime
credentials and selected credential patterns.

Manual review and independent secret scanning are
required before public publication.
