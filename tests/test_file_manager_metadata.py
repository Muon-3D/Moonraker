import base64
import io
import textwrap
from pathlib import Path

from PIL import Image

from moonraker.components.file_manager.metadata import extract_metadata


def test_extract_metadata_extracts_all_thumbnails(tmp_path: Path) -> None:
    slice_path = Path(__file__).parent / "assets" / "muon_toolpath" / "orcaslicer.gcode"
    gcode = tmp_path / slice_path.name
    images = (
        ("thumbnail", "PNG", 64),
        ("thumbnail_jpg", "JPEG", 96),
        ("thumbnail_qoi", "QOI", 128),
    )
    gcode.write_bytes(slice_path.read_bytes())
    with gcode.open("a") as file:
        for tag, fmt, edge in images:
            with Image.new("RGB", (edge, edge), "red") as img, io.BytesIO() as buf:
                img.save(buf, format=fmt)
                payload = base64.b64encode(buf.getvalue()).decode("ascii")
            file.write(f"\n; {tag} begin {edge}x{edge} {len(payload)}\n")
            for line in textwrap.wrap(payload, 78):
                file.write(f"; {line}\n")
            file.write(f"; {tag} end\n")

    metadata = extract_metadata(str(gcode), [])

    assert metadata["slicer"] == "OrcaSlicer"
    thumbnails = metadata["thumbnails"]
    assert [(t["width"], t["height"], t["relative_path"]) for t in thumbnails] == [
        (32, 32, ".thumbs/orcaslicer-32x32.png"),
        (64, 64, ".thumbs/orcaslicer-64x64.png"),
        (96, 96, ".thumbs/orcaslicer-96x96.jpg"),
        (128, 128, ".thumbs/orcaslicer-128x128.png"),
    ]
    for thumb, fmt in zip(thumbnails, ("PNG", "PNG", "JPEG", "PNG")):
        path = tmp_path / thumb["relative_path"]
        assert path.stat().st_size == thumb["size"]
        with Image.open(path) as img:
            assert img.format == fmt
            assert img.size == (thumb["width"], thumb["height"])
            img.load()
