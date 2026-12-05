# Security policy

Report vulnerabilities privately through **Security → Report a vulnerability**
if private reporting is enabled on the GitHub repository. Otherwise, contact
a maintainer privately before posting a reproducer. Include the affected
version, impact and steps with synthetic data.

Run the personal mode on loopback. For remote deployments use HTTPS,
an explicit host allowlist and a trusted authentication provider. Protect
encryption keys, PostgreSQL backups and the target registry separately.
Grant Oracle accounts only the privileges required by the registered
operations. Keep production write execution disabled unless the deployment
has independently reviewed and authorized it.
