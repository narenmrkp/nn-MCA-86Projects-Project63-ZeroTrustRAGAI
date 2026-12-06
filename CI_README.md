# ZeroTrust RAG AI - Security CI Package

Project 63 / 86

Designed by Narendra Nandyala

Former Jr Works Manager (Group-B Gazetted),
Ministry of Defence, Government of India.

MCA Cyber Security - SRM-IST Chennai (Pursuing).

## Business Purpose

Automated validation of identity authentication,
role-based authorization, document integrity,
session expiry and security input inspection.

## Standalone Execution

    python -m pip install -r requirements-ci.txt
    python -m pytest tests/test_phase9_unit.py -v

## Docker Build

    docker build -f deployment/Dockerfile.ci -t zerotrust-rag-ci:latest .

## Hardened Container Execution

    docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges zerotrust-rag-ci:latest

## GitHub Actions

The security-ci.yml workflow executes on push,
pull request and manual workflow dispatch.

It performs Python syntax validation, standalone
security tests, Docker build and container smoke tests.

## Security Controls

- Non-root container execution
- Restricted Docker build context
- Network-disabled container test execution
- Read-only container filesystem
- Linux capabilities removed
- No embedded runtime credentials
- JUnit test evidence
- Synthetic document corpus

## Scope and Limitations

This is a standalone security unit-test container,
not a complete GPU inference application container.

NeMo, ChromaDB, FastAPI and Gradio runtime integration
are tested separately in the Colab laboratory.

The original notebook remains private.

Remote GitHub Actions and Docker execution must be
verified from actual logs before claiming success.
