# Evidence Pack — SELO Standards Refactoring (`#34`, `#35`, `#36`, `#37`, `#38`)

## 1. Scope & Issues Closed

| Issue | Theme | Files Changed |
|---|---|---|
| `#34` | **Primitive Obsession** (keys, signatures, nonces, push configs) | `selo/crypto/primitives.py`, `selo/crypto/ratchet.py`, `selo/identity.py`, `selo/store.py`, `selo/push.py` |
| `#35` | **Data Clumps** (`RatchetHeader`, `RatchetState`, `EnvelopeContext`) | `selo/crypto/ratchet.py`, `selo/envelope.py` |
| `#36` | **Feature Envy / Message Chains** in orchestration layer | `selo/identity.py`, `selo/card.py`, `selo/envelope.py`, `selo/sidecar.py`, `selo/sessions.py`, `selo/peers.py`, `selo/local.py` |
| `#37` | **Speculative Generality & Middle Man** | `selo/org.py`, `selo/keystore.py`, `selo/refagent.py` |
| `#38` | **Repeated Switches, Mysterious Name, Shotgun Surgery, Duplicated Code** | `selo/net.py`, `selo/crypto/noise.py`, `selo/policy.py`, `selo/card.py`, `selo/__main__.py`, `selo/jcs.py` |

## 2. Key Changes & Invariants Preserved

- **Zero wire-format or cryptographic vector drift:** All domain value types (`Ed25519PublicKey`, `X25519PublicKey`, `SymmetricKey`, `Signature`, `Nonce`, `AgentId`) subclass `bytes`/`str` with strict type (`isinstance(..., (bytes, bytearray))` for fixed-byte types, rejecting `int` inputs) and length/format validation at construction time, preserving full compatibility with `cryptography`, `jcs.canonicalize`, `json.dumps`, and `tests/vectors/selo_v1.json`.
- **Data Clump Encapsulation (`#35`):**
  - `RatchetHeader` and `RatchetState` unify wire parsing, serialization, and transactional snapshot/restore in `selo/crypto/ratchet.py`.
  - `EnvelopeContext` unifies envelope decoding, `MAX_BODY` enforcement, `signing_input()`, and `verify_signature()` across `seal()` and both cached/resolved verification paths in `open_envelope()`.
- **Orchestration Tell-Don't-Ask (`#36`):**
  - Added `CardInfo.{seq,sig_pub,is_key_usable,sig_pub_for,agree_pub_for}`, `card_needs_refresh()`, `Identity.is_key_usable()`, `Store.data_key`, and `Session.{is_expired,matches_initiator_keys,to_storage_dict,from_storage_row}` to eliminate deep `info.kel.*` and `c["capabilities"]["extensions"][0]["params"]` chains.
  - Factored shared HTTP/frame dispatch and peer URL/auth helpers in `selo/local.py`.
- **Speculative Generality & Middle Man (`#37`):**
  - Removed dead `ImportError` Shamir fallback, duplicated `random_secret()`, and unreachable `split is None` guards in `selo/org.py`.
  - Added opt-in `verify_audit: bool = False` to `Organization.load()` so default loading stays available for revocation serving while `Organization.load(..., verify_audit=True)` fails closed (`SeloError("audit_tampered")`), plus shared `AuditLog._record_hash()` and malformed-record validation in `AuditLog.verify()`.
  - Converted `KeyStore` to `ABC` with `@abstractmethod`, deduplicated CLI subprocess calls, and replaced the `open_keystore()` `if/elif` chain with `_BACKEND_FACTORIES`.
  - Replaced `RefAgent`'s 10-branch `if method == ...` chain and `json.loads(json.dumps(...))` deep copies with `_rpc_methods` dispatch (with `isinstance(method, str)` check returning JSON-RPC `-32601` for non-string/unhashable methods) and `copy.deepcopy`.
- **Code Standards & Bug Fix (`#38`):**
  - `selo/net.py`: Shared `_open_response()` (closing connections on `BaseException`) and `_read_bounded()` across `request()`/`stream()`, replaced scheme switch with `_conn_builders`, and fixed the bug where `HttpClient._prepare_request()` ignored caller-supplied `timeout`.
  - `selo/crypto/noise.py`: Clarified internal locals and `_dh_operands()` lookup while preserving all existing public Noise keyword parameter names (`ck`, `ikm`, `n`, `k`, `ad`, `pt`, `ct`) and public attributes (`s`, `e`, `rs`, `re`, `h`, `ck`, `ss`, `idx`).
  - `selo/policy.py`: Renamed `Hook`/`NullHook` to `PolicyHook`/`NullPolicyHook` with backwards-compatible aliases.
  - `selo/card.py` & `selo/__main__.py`: Shared `_jws_header()`, `_jsonrpc_interface()`, and single-source `COMMAND_SPECS` registry.
  - `selo/jcs.py`: Eliminated repeated `(ip + fp).lstrip("0")` via `raw_digits`, fixed the raw docstring `SyntaxWarning`, and kept direct list/dict `@_write` handlers without extra wrapper recursion frames so deep nesting (`400+` levels) remains intact.

## 3. Verification

- **Baseline before changes (`d1ab3a2`):**
  - Command: `python -m unittest discover -s tests -t .`
  - Result: `Ran 203 tests in 85.200s — OK (skipped=1)` (1 skipped test is OS-specific).
- **Validated code revision (`aac2e4b30fd06b3c1b7b30cd312f7b5c32191a6c`, merged with `origin/main` `6d488d5`; no code changes after this SHA):**
  - Targeted regression + vector suite: `python -m unittest tests.test_standards_refactor tests.test_selo_vectors tests.test_crypto_vectors` → `Ran 24 tests in 0.117s — OK` (including `test_noise_keyword_argument_compatibility` covering keyword calls on `noise_hkdf`, `CipherState`, and `SymmetricState`).
  - Full local suite (Windows Python 3.13, without optional `a2a-sdk` interop extra): `python -m unittest discover -s tests -t .` → `Ran 216 tests in 93.590s — OK (skipped=5)` (4 `a2a-sdk` interop skips + 1 POSIX permissions skip; CI matrix installs `.[interop]` across Ubuntu/Windows × Python 3.11/3.12).
  - Public AST signature check across all modified `selo/` modules vs `origin/main`: zero breaking parameter renames or removals (only backwards-compatible optional additions `Ratchet.__init__(..., state=None)` and `Organization.load(..., verify_audit=False)`).
