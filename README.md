# @dodgy-cloud/oci-identity

Swamp behaviors for Oracle Cloud Infrastructure (OCI) identity, built for
service users that may do one thing only.

| Type                                | What it manages                                                          |
| ----------------------------------- | ------------------------------------------------------------------------ |
| `@dodgy-cloud/oci-identity/group`   | A group, and a record of its members                                     |
| `@dodgy-cloud/oci-identity/policy`  | A policy: its statements, with the added and missing ones named on drift |
| `@dodgy-cloud/oci-identity/user`    | A user, which credential types it may have, and the groups it is in      |
| `@dodgy-cloud/oci-identity/api-key` | An API signing key of a user; the private key is kept in the vault       |

Compartments, dynamic groups, other credential types and the features of
identity domains (apps, sign-on policies, federation) are not covered yet. In a
tenancy with identity domains, users and groups are those of the Default domain.

## Example: a user for one bucket

This user can run
[`@dodgy-cloud/oci-object-storage-datastore`](https://github.com/tgmux/swamp-oci-object-storage-datastore)
in one bucket and nothing else.

```yaml
# group: swamp-datastore-group
globalArguments:
  groupName: swamp-datastore
  description: May use the swamp datastore bucket
---
# policy: swamp-datastore-policy
globalArguments:
  policyName: swamp-datastore
  compartmentId: ocid1.compartment.oc1..aaaa
  description: Object access to the swamp datastore bucket, without deleting versions
  statements:
    - >-
        Allow group id ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
        to inspect buckets in compartment id ocid1.compartment.oc1..aaaa
        where target.bucket.name = 'my-swamp'
    - >-
        Allow group id ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
        to manage objects in compartment id ocid1.compartment.oc1..aaaa
        where all {target.bucket.name = 'my-swamp', any {request.permission = 'OBJECT_INSPECT',
        request.permission = 'OBJECT_READ', request.permission = 'OBJECT_CREATE',
        request.permission = 'OBJECT_OVERWRITE', request.permission = 'OBJECT_DELETE'}}
---
# user: swamp-datastore-user
globalArguments:
  userName: swamp-datastore
  description: Service user of the swamp datastore
  groupIds:
    - ${{ data.latest("swamp-datastore-group", "group").attributes.id }}
  capabilities:
    canUseApiKeys: true
    canUseConsolePassword: false
    canUseAuthTokens: false
    canUseSmtpCredentials: false
    canUseDbCredentials: false
    canUseCustomerSecretKeys: false
    canUseOAuth2ClientCredentials: false
---
# api-key: swamp-datastore-key
globalArguments:
  targetUserId: ${{ data.latest("swamp-datastore-user", "user").attributes.id }}
```

Run `create` on each, in that order. The permission list leaves out
`OBJECT_VERSION_DELETE`: with versioning on, whoever steals the key can hide or
overwrite objects, but the old versions stay.

## Authentication

Every type takes the same credential arguments:

| Argument                                                            | Meaning                                                                                                                                      |
| ------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth`                                                              | `api_key` (default), `security_token` (`oci session authenticate`), `instance_principal` or `resource_principal`. Defaults to `OCI_CLI_AUTH` |
| `configFile`, `profile`                                             | OCI config file and profile for `api_key` and `security_token`. Default `~/.oci/config`, `DEFAULT`                                           |
| `tenancyId`, `userId`, `fingerprint`, `privateKey` (+ `passphrase`) | An API key given directly instead of a config file. Set all four or none; wire the key from a vault                                          |
| `region`                                                            | Any subscribed region, used to look up the home region. Defaults to the profile's or the instance's                                          |
| `homeRegion`                                                        | The tenancy's home region; skips the lookup                                                                                                  |

These are the credentials that make the calls, so they need the right to manage
users, groups or policies. All calls go to the home region, the only one that
accepts identity changes.

## How the methods behave

- `create` adopts a resource of the same name as it is, with a warning that
  lists the drift. Run `update` to apply the settings.
- `update` sends only what differs, guarded by the resource's ETag. A setting
  left out is not managed, but one that is set is managed whole: `statements`,
  `groupIds` and `freeformTags` replace what is there.
- `delete` needs `confirm`: the resource's name, or the key's fingerprint. A
  user is first taken out of its groups. A group with users is refused.
- `sync` records `status: not_found` when there is no such resource, and `drift`
  otherwise. OCI's `NotAuthorizedOrNotFound` is an error, never absence.
- `email` is optional. A tenancy with identity domains asks for one only while
  its domain setting `primaryEmailRequired` is on. An email must be unique in
  the tenancy.
- OCI takes a few seconds to make new users, groups and policies known
  everywhere. Calls that follow a creation wait up to about 15 seconds for it.
  Access that was just granted can come and go for a few minutes, so test a new
  key again before you distrust its policy.

## API keys

`api-key` `create` makes a 2048-bit RSA pair. The private key is written to the
vault as `privateKey` of the `key` data, before the public key is registered;
`status` holds the fingerprint and no secret. Running it again does nothing
while the key is live. To let no private key pass through swamp, give
`publicKey` instead.

OCI allows three keys per user. To rotate one, make a second `api-key` behavior,
move the clients over, then `delete` the first.

`delete` makes the key useless by removing it from the user, and removes swamp's
record of it. The vault entry with the private key stays; find its name (ending
in `create-key-key-privateKey`) with `swamp vault list-keys <vault>` and remove
it with `swamp vault delete <vault> <key>`.

## Development

```sh
deno check extensions/behaviors/*.ts
deno lint extensions/
deno test -A extensions/
```

The tests run against an in-memory fake; `sdk_test.ts` runs the real SDK with
`fetch` stubbed. No test calls OCI.

## Licence

MIT
