# Browser journeys against the compiled server

Exercise the embedded dashboard and the Rust API together. Launch a new loopback demo process per test with private, disposable storage. The only setup outside the UI is the initial host administrator, a throwaway master key and the per-start local launch link. Never send provider traffic, use production credentials or modify a running instance.

The developer opens a local session, configures an isolated template, starts a workspace, uses the terminal and files, checks logs, stops, restarts and removes the workspace. The team administrator signs in, manages members, groups, capacity, policies, templates and sandboxes, verifies access as a member and checks the audit trail. A gateway journey manages a provider and model, launches a sandbox with that model, exercises session revocation and verifies the outcome. Use the real UI for actions and assertions. Keep VM-dependent runtime guarantees separate.
