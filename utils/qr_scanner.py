import cv2
import numpy as np
from pathlib import Path

def scan_qr_code(image_source):
    try:
        if isinstance(image_source, (str, Path)):
            image = cv2.imread(str(image_source))

        elif isinstance(image_source, bytes):
            image = cv2.imdecode(
                np.frombuffer(image_source, np.uint8),
                cv2.IMREAD_COLOR
            )

        elif hasattr(image_source, "getvalue"):
            image = cv2.imdecode(
                np.frombuffer(image_source.getvalue(), np.uint8),
                cv2.IMREAD_COLOR
            )

        else:
            image = cv2.imdecode(
                np.frombuffer(image_source.read(), np.uint8),
                cv2.IMREAD_COLOR
            )

        if image is None:
            raise ValueError("Unable to read the uploaded image.")

        detector = cv2.QRCodeDetector()
        data, points, _ = detector.detectAndDecode(image)

        return data if data else None

    except Exception as exc:
        raise RuntimeError(f"QR scanning failed: {exc}")
