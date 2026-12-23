# AgentShield X Synthetic Dataset Card

- Name: AgentShield X synthetic MCP/agent configuration cases
- Version: 1.0.0
- Size: 16 JSONL cases
- Purpose: Unit tests, demonstration and controlled benchmark of defensive static rules.
- Provenance: Authored synthetic examples; no real organizations, credentials, users, or MCP servers.
- Contents: Safe baselines, tool-description injection indicators, schema breadth,
  duplicate tool names, broad permissions, fake secret-shaped text, tool-definition
  drift, unpinned dependency references, command-execution policy gaps, untrusted
  tool output, provenance gaps, prompt trust-boundary problems and false-positive controls.
- Safety: All risky strings are inert text. No executable exploit payloads, real keys,
  network destinations or live server connections are included.
- Labels: `expected_rule_ids` are expected rule-family outputs for these fixtures.
- Limitations: Small, hand-authored dataset. It is not representative of the full
  distribution of malicious MCP servers or real-world vulnerabilities. Metrics on
  this dataset must not be presented as production detection accuracy.
- Licensing: Original project-authored synthetic content; suitable for inclusion
  in this hackathon repository.
