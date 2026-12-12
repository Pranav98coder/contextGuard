# ContextGuard

Adaptive, context-aware vulnerability detection and remediation.

ContextGuard finds security issues in a whole repository or in a single change, uses the surrounding code to
decide what is really exploitable, remembers how engineers judged similar issues before (without ever silencing a
finding on its own), and proposes fixes that are verified before a build is promoted. Everything runs offline.

> Work in progress: the engine, server, UI and integrations are added in the following commits.
