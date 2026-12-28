package schemas

import _ "embed"

// ManifestV01 is the embedded JSON Schema (Draft 2020-12) for SAL SUBMISSION manifests.
//
//go:embed manifest-v0.1.schema.json
var ManifestV01 []byte

// EventsV01 is the embedded JSON Schema (Draft 2020-12) for all SAL log events,
// including SUBMISSION, VERDICT, DISPUTE, DISPUTE_RESOLUTION, and METADATA_UPDATE.
//
//go:embed events-v0.1.schema.json
var EventsV01 []byte
