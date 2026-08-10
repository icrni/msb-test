# Setup: ReversingLabs rl-protect-skills Plugins

This pull request vendors ReversingLabs' `rl-protect-skills` Claude Code plugins into `.claude/plugins/` to enable automated software supply-chain security scanning directly within Claude Code sessions. These plugins analyze dependencies for vulnerabilities, scan artifacts for malware, and detect exposed secrets, ensuring that code modifications remain secure before merging. Maintainers will benefit from this setup by catching supply-chain risks early and enforcing security best practices seamlessly during AI-assisted development.

## Configuration

To authenticate the plugins with your Spectra Assure account, run the following command:

```bash
rl-protect server connect --rl-token=<PASTE-YOUR-SPECTRA-ASSURE-TOKEN-HERE>
```

A free Spectra Assure Community token can be obtained at secure.software, and the token starts with `rlcmm-` for a Community account or `rls3c-` for an Enterprise account (in which case `--rl-server`/`--rl-org` are also required — see the vendored `rl-protect-connect` plugin's own instructions for that case).