<!-- SPDX-License-Identifier: CC-BY-4.0 -->
# Hardware attestation and on-device grant verification

The hardware path uses Google Confidential Space on Intel TDX. The patient runs the existing `twin` CLI locally on the phone, for example in an Android terminal with Python 3.12 or later and the project's Python dependencies installed. The encrypted keystore, challenge, verification policy, and key-release decision stay on that device. This path uses a terminal client. A native mobile app and Android Keystore integration are separate work.

## Set up the synthetic deployment

1. Put the prototype services behind access-controlled infrastructure before making them reachable by the phone and workload. Configure `TWIN_HOST_URL`, `TWIN_LOG_URL`, `TWIN_RELAY_URL`, and `TWIN_WITNESS_URL` on the phone with those HTTPS endpoints. Establish trust in the witness endpoint before `uv run twin init` pins its public key. Ingest synthetic observations using the phone's keystore and retain the person key ID printed by `twin init`.
2. Build the measured image with `docker build -f due/docker/confidential.Dockerfile -t YOUR_IMAGE .` and publish it to a registry you administer. Record the **registry manifest digest**, which differs from Docker's local image ID. Review the image contents before trusting the digest on the phone.
3. Deploy that exact digest as a production Confidential Space workload on Intel TDX, using a current production launcher and the service account and project you intend to pin. Use the image entrypoint and default `Never` restart policy. Provide `DUE_IMAGE` (the manifest digest), `DUE_PERSON` (the person's raw Ed25519 public key in standard Base64), and the HTTPS endpoints `TWIN_HOST_URL`, `TWIN_LOG_URL`, and `TWIN_RELAY_URL`. Resolve the person public key from the authenticated log service's actor registry using the ID from step 1.
4. On the phone, pin the trusted deployment and request attestation:

   ```sh
   uv run twin configure-hardware 'sha256:REVIEWED_DIGEST' 'PROJECT_NUMBER' 'SERVICE_ACCOUNT_EMAIL'
   uv run twin requests
   uv run twin challenge 'REQUEST_ID'
   uv run twin grant 'REQUEST_ID'
   ```

   The challenge command sends the request to the workload. Retry the grant command after the reply reaches the relay. Issue a new challenge if the old one expires.

## Release checks

The phone signs a one-use challenge. Inside the measured image, the workload generates its X25519 recipient key and Ed25519 session key. It sends a digest binding both keys, the signed challenge, the access request, and the lock statement to the launcher. The launcher obtains a Google-signed attestation token. The relay transports the token back to the phone.

The phone verifies the signature with Google's published signing keys. It checks issuer, audience, freshness, the challenge binding, hardware model, Secure Boot, debug and current support status, the reviewed image and command, project number, and service account. Only then does it wrap record keys and seal the grant to the attested X25519 key. It logs a commitment to the verified evidence, including the token hash. A delivery retry requires fresh verified evidence for the same request and recipient key. The hardware policy persists in the encrypted device keystore and rejects simulated evidence.

The hardware image supports an analysis-only grant bounded to five minutes. It decrypts into temporary memory-backed storage and implements signed deletion and expiry cleanup. Hardware grants currently have no output export, researcher-supplied workload execution, or lease renewal. The existing Docker demo keeps its simulated analysis and export path.

The local tests use signed token fixtures and test rejection of simulated or altered evidence. A live Confidential Space deployment and a phone are required to validate the provider's actual token, device installation, and remote release end to end.

[Google launcher and token request protocol](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/connect-external-resources) · [Google attestation claims](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-claims) · [Google token validation keys](https://docs.cloud.google.com/confidential-computing/confidential-space/docs/reference/token-validation-endpoint-fields)
