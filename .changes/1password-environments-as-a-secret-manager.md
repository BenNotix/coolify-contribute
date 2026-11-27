---
type: added
---
1Password Environments as a secret manager source, read with a service account token

- Add the token in `Security` > `Integration tokens`, then set the Environment ID in the `Secret manager` section of a resource and reference its secrets with `{{vault.KEY}}`
