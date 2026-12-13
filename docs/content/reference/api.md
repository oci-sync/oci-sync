---
title: API
weight: 20
type: redoc
description: The REST API, rendered from its OpenAPI specification.
---

The interface uses nothing but this API. Authenticate with an API token (your name → API
tokens) as `Authorization: Bearer <token>`; a token can do what its owner can, except
create tokens. A running OCI Sync serves the same specification at `/api/v1/openapi.yaml`,
and lets you try it with Swagger UI at `/api-docs`, once signed in. This page is the
specification of this version of the documentation, from `api/openapi.yaml`.
