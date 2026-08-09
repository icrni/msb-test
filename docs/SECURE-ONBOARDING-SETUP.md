## Vendoring ReversingLabs `rl-protect-skills` Claude Code Plugins

The ReversingLabs `rl-protect-skills` plugins provide automated software supply-chain security scanning directly within Claude Code, checking dependencies for vulnerabilities, malware, and exposed secrets. Maintainers should run these plugins in sessions on this repository to ensure that any code or dependencies generated or modified by the assistant are securely vetted before integration, preventing the introduction of supply-chain risks. 

These plugins have been vendored directly into the repository under `.claude/plugins/`.

### Setup

To connect your environment to Spectra Assure, execute the following command:

```bash
rl-protect server connect --rl-token=<PASTE-YOUR-SPECTRA-ASSURE-TOKEN-HERE>
```

A free Spectra Assure Community token can be obtained at secure.software, and the token starts with `rlcmm-` for a Community account or `rls3c-` for an Enterprise account (in which case `--rl-server`/`--rl-org` are also required — see the vendored `rl-protect-connect` plugin's own instructions for that case).