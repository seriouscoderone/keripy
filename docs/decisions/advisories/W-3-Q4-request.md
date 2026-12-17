# Consultation Request

- **Correlation:** W-3/Q4
- **Requester:** architect
- **Blocking:** yes, before ADR-003 commit; independent documentation can continue
- **Objective:** Preserve secret transport/derivation compatibility while adding uniform inputs.
- **Question:** What exact command-specific passcode/seed normalization must the new transport preserve, and is changing any discrepancy a library/UX change requiring a separate human decision?
- **Environment:** keripy c8c1870c60744d505eba82602c83cb4796085f31; Python3.14/HIO0.7.21.
- **Evidence / File Links:** common/existing.py:46-59; app/habbing.py:262-268; commands/passcode/set.py:49-66; W-1 Q4/Q14. ADR-003 draft is in the same decisions directory.
- **Options Considered:**
  1. Secret byte transport removes only a terminal newline and otherwise preserves exact input; existing command-specific derivation remains in audited adapters, with discrepancies named.
  2. Normalize all passcodes uniformly, which could select different keys and must not happen without explicit approval and compatibility tests.
- **Requested Output:** Source-cited normalization facts and any candidate decision, not a new normalization implementation. Existing argv/environment support remains, with no secret values in parsers, errors or metadata. Please reuse existing evidence; no broad suite is needed.
