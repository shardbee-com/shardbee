"""HF, Pirate Face, and OpenFace bridge package (D7/D11/M4)."""

from shardbee.bridge.hf import ImportResult, import_hf, parse_hf_spec
from shardbee.bridge.licence import (
    LicenseError as LicenseError,
    check_hf_license as check_hf_license,
)
from shardbee.bridge.openface import (
    OpenFaceClient,
    OpenFaceError,
    OpenFaceOrderConflictError,
    OpenFaceRepoEntry,
    is_openface_url,
    verify_of_torrent_for_files,
)
from shardbee.bridge.pirateface import (
    PirateFaceClient,
    PirateFaceError,
    verify_pf_torrent_for_files,
)
from shardbee.bridge.verify import VerifiedExternalTorrent, verify_external_torrent
