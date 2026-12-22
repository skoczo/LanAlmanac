# Code scanning triage

## Package worker: remote shell command execution

The Go package worker is a privileged service-to-service API, not an end-user API. Its v1 contract accepts shell programs in OS profiles, including inventory commands, detection commands, update and patch commands, and elevation wrappers. The worker authenticates requests with a shared HMAC secret; possession of that secret grants access to the remote execution API. In the app, `OsProfileResource` requires `gnm-admin` for profile creation, editing, import, and dry runs. Treat imported profiles as executable code and review their commands, wrappers, and environment before use.

CodeQL correctly identifies the flow from the request to the remote SSH shell. POSIX quoting protects individual values in the expected context; it does not make an arbitrary command, template, or environment map safe to accept from untrusted callers. Keep the worker and its secret accessible only to the application service, and grant managed SSH accounts only the permissions they need. Do not expose this API to end users or use the shared secret as a lower-privilege credential. If that trust boundary cannot be guaranteed, keep the alert open and disable access until the protocol is restricted to worker-owned operation IDs with typed, validated arguments.

## Discovery TLS

The HTTP title and TLS certificate probes now use JVM trust and endpoint verification. Devices with untrusted self-signed certificates or certificates without a matching IP subject alternative name will not yield HTTPS/TLS discovery hints. For managed devices, configure an approved JVM trust store and issue certificates with matching IP SANs rather than bypassing validation.

## Backup archive IV

`BackupArchiveCryptoHelper.encryptFile` generates a fresh 12-byte AES-GCM IV using `SecureRandom` and stores it after the salt. The reported `DECRYPT_MODE` call reads that stored IV; it is not a static encryption IV. Generating a new IV during restore would break compatibility with existing archives. If the warning persists after re-scanning, verify that it still points only to the decryption call before marking it as a false positive.
