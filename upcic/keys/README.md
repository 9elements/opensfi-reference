# Demo / Test Signing Keys (NOT FOR PRODUCTION)

The Ed25519 private keys in this directory (`opensfi_demo_ed25519*.pem`) are
ephemeral, publicly committed **test fixtures** created solely for automated
QEMU, Arm FVP, unit test, and tamper/revocation verification:

- `opensfi_demo_ed25519.pem` — Key ID 1 (active demo key matching `OpenSfiDemoPubKey.h`)
- `opensfi_demo_ed25519_k2.pem` — Key ID 2 (key-rotation test fixture)
- `opensfi_demo_ed25519_k3_revoked.pem` — Key ID 3 (revocation / rejection test fixture)

**Do not use these keys in any real hardware or production deployment.**
