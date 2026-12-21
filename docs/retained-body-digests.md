# Retained HTTP body digests

FlowStore records the request and response independently. A request ID identifies an exchange in the store. A digest identifies retained bytes. Repeated content can have the same digest across distinct exchanges.

## Version 1

The nullable `body_digest_version` field identifies the representation shared by the non-null digest columns on the same row. Version 1 uses lowercase hexadecimal SHA-256 over the decoded bytes retained for that side after applying its size limit and before optional storage gzip. Storage compression does not change the digest.

| Stored state | Interpretation |
| --- | --- |
| Body stored, truncation false | The digest covers the retained decoded body. |
| Body stored, truncation true | The digest covers a prefix. It cannot establish the absence of content beyond that prefix. |
| No stored bytes or no digest | The digest is unavailable. An absent value does not establish that the original body was empty. |
| Missing or unfamiliar version | Treat the representation as unknown. Do not compare it as version 1. |

Read the side-specific size, storage and truncation flags with the digest. A failed exchange can still have a retained request. An HTTP status alone cannot establish either side's availability. Uncommitted observations have no durable row. Removal of a row ends its availability.

Existing stores gain nullable columns on open. Migration leaves historical values unknown. New producer identity fields are populated only when the trusted run matches the resolved evidence owner. A display name alone cannot supply missing attribution.

These are storage semantics. They do not change HTTP capture limits, grant access, or expose a new API.
