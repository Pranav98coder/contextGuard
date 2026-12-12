# repo-archives/

Optional. Put zip archives of repositories you want ContextGuard to scan here (for example
`atlas-order-services-main.zip`). At start-up every `*.zip` in this folder is extracted **read-only** into
`<CG_DATA_DIR>/archives/<name>` (a trailing `-main` / `-master` is dropped from the name), and the
repository appears in the UI, the API (`GET /api/repos`) and the CLI.

- Archives are never modified and never committed: everything here except this README is gitignored.
- The Docker image copies this folder, so archives placed here before `docker build` are available in the container.
- Another folder can be used with `CG_REPO_ARCHIVES_DIR`.
- Repository zips can also be uploaded at run time from the UI (Full scan → Upload) or `POST /api/repos/upload`.

Without any archive the app runs on the bundled synthetic fixture `acme-orders`
(`code/src/sample_data/repos/acme-orders`), which is what the tests and demos use.
