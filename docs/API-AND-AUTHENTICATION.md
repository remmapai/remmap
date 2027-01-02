# API and authentication scan results

## Repeated API advisories

API scans aggregate repeated input-bound and documentation advisories (API011, API016, API017, API018, API020, API021, API022, API030, and API031) by specification file, rule, severity, and remediation. Each grouped finding includes `metadata.occurrence_count` and `metadata.merged_findings` containing all original occurrences, while severity remains unchanged. Other API security rules remain separate. Suppression and baselines are applied to individual occurrences prior to regrouping.

Each entry in `metadata.merged_findings` records the original rule, file, line, message, and evidence.
Baselines saved with either the previous individual findings or the grouped findings remain usable.

## Authentication settings and translation catalogs

AUTH018 does not report missing issuer, audience, or JWKS settings for locale JSON/YAML files that contain only translated interface text.
The file must be named for a locale, such as `en.json` or `pt-BR.json`, and be located directly in a `locale`, `locales`, `i18n`, `lang`, `langs`, `translation`, `translations`, or `messages` directory.
Other security findings in those files are still reported.

Actual authentication configuration is still checked.
When that configuration is missing token-validation settings, the AUTH018 finding identifies the file and the line of the authentication setting.
