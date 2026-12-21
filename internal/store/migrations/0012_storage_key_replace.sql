-- Copyright the mirror contributors.
-- SPDX-License-Identifier: MIT

-- mirror storage replace-key writes its own kind at the next start (docs/concepts/11-host-operation.md, Replace the
-- key of encrypted blobs).
INSERT INTO audit_kinds (kind) VALUES ('storage.key-replace');
