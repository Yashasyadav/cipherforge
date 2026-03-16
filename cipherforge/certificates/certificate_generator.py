import hashlib
import json
import os
import platform
from datetime import datetime
from io import BytesIO
from typing import Any, Dict, Optional, Tuple
from xml.sax.saxutils import escape

from cipherforge.certificates.verification_engine import create_audit_signature, serialize_proof

IS_REPORTLAB_AVAILABLE = True
IS_SEGNO_AVAILABLE = True
try:
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_CENTER, TA_LEFT
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import inch
    from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
except ImportError:
    IS_REPORTLAB_AVAILABLE = False

try:
    import segno
except ImportError:
    IS_SEGNO_AVAILABLE = False


BRAND_COLOR = "#0F766E"
BRAND_DARK = "#0B172A"
BORDER_COLOR = "#D6DEE8"
SURFACE_LIGHT = "#F8FAFC"
TEXT_MUTED = "#475569"
SUCCESS_COLOR = "#15803D"
WARNING_COLOR = "#B45309"
DANGER_COLOR = "#B91C1C"


class CertificateGenerator:
    def generate_sha256_hash(self, value: Any) -> str:
        if isinstance(value, bytes):
            payload = value
        elif isinstance(value, str) and os.path.exists(value):
            digest = hashlib.sha256()
            with open(value, "rb") as handle:
                for chunk in iter(lambda: handle.read(1024 * 1024), b""):
                    digest.update(chunk)
            return digest.hexdigest()
        else:
            payload = json.dumps(value, sort_keys=True, default=str).encode("utf-8") if not isinstance(value, str) else value.encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def build_local_audit_payload(
        self,
        operation_result: Any,
        *,
        ai_review: Optional[Dict[str, Any]] = None,
        approval: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        payload = {
            "operation": {
                "application": "CipherForge Enterprise v2.0",
                "operating_system": f"{platform.system()} {platform.release()}",
                "timestamp": datetime.utcnow().isoformat(),
                "path": operation_result.path,
                "target_name": operation_result.target_name,
                "target_type": operation_result.deletion_type,
                "wipe_method": operation_result.method,
                "passes": self._get_passes(operation_result.method),
                "status": operation_result.op_status,
                "verification": operation_result.ver_status,
                "start_ts": operation_result.start_ts,
                "end_ts": operation_result.end_ts,
                "ancillary_actions": operation_result.ancillary_actions,
                "metadata": operation_result.metadata,
            }
        }
        if ai_review:
            payload["operation"]["pre_wipe_ai"] = self._compress_ai_review(ai_review)
        if approval and approval.get("approved"):
            payload["operation"]["high_risk_approval"] = {
                "approved_by": approval.get("approved_by", "authorized user"),
                "approved_at": approval.get("approved_at", datetime.utcnow().isoformat()),
            }
        payload["signature"] = create_audit_signature(payload["operation"])
        return payload

    def generate_json_proof(self, payload: Dict[str, Any], output_path: str) -> Tuple[str, Dict[str, Any]]:
        verification_data = self.build_verification_data(payload)
        with open(output_path, "w", encoding="utf-8") as handle:
            json.dump(verification_data, handle, indent=4)
        return output_path, verification_data

    def generate_qr_code(self, payload: Dict[str, Any], output_path: Optional[str] = None) -> bytes | str:
        if not IS_SEGNO_AVAILABLE:
            raise RuntimeError("Segno library not installed. Cannot generate QR code.")

        verification_data = self.build_verification_data(payload)
        qr_data = serialize_proof(verification_data)
        qr_code = segno.make(qr_data, error="M")
        if output_path:
            qr_code.save(output_path, kind="png", scale=8, border=3)
            return output_path

        buffer = BytesIO()
        qr_code.save(buffer, kind="png", scale=8, border=3)
        return buffer.getvalue()

    def generate_pdf_certificate(self, payload: Dict[str, Any], output_path: str) -> Tuple[str, str]:
        if not IS_REPORTLAB_AVAILABLE:
            raise RuntimeError("ReportLab library not installed. Cannot generate PDF certificate.")

        verification_data = self.build_verification_data(payload)
        operation = payload["operation"]
        signature = payload["signature"]
        certificate_id = signature["content_hash"][:16].upper()
        doc = SimpleDocTemplate(
            output_path,
            pagesize=letter,
            leftMargin=0.65 * inch,
            rightMargin=0.65 * inch,
            topMargin=0.7 * inch,
            bottomMargin=0.7 * inch,
        )
        styles = self._build_styles()
        elements = []

        elements.extend(self._build_cover_section(operation, certificate_id, styles))
        elements.append(Spacer(1, 0.2 * inch))
        elements.append(self._build_section_heading("Certificate Summary", styles))
        elements.append(self._build_key_value_table(self._build_summary_rows(payload, certificate_id), styles))
        elements.append(Spacer(1, 0.16 * inch))
        elements.append(self._build_section_heading("Operation Details", styles))
        elements.append(self._build_key_value_table(self._build_operation_rows(payload), styles))

        ai_review = operation.get("pre_wipe_ai")
        if ai_review:
            elements.append(Spacer(1, 0.16 * inch))
            elements.append(self._build_section_heading("Pre-Wipe AI Review", styles))
            elements.append(self._build_key_value_table(self._build_ai_rows(ai_review), styles))

        approval = operation.get("high_risk_approval")
        if approval:
            elements.append(Spacer(1, 0.16 * inch))
            elements.append(self._build_section_heading("High-Risk Authorization", styles))
            elements.append(self._build_key_value_table(self._build_approval_rows(approval), styles))

        conclusion = (
            f"This certificate confirms that CipherForge completed a {self._normalize_wipe_method(operation.get('wipe_method', ''))} "
            f"sanitization workflow for the specified target and recorded verifiable cryptographic proof of completion. "
            f"Post-operation verification returned a status of {operation.get('verification', 'N/A')}."
        )
        elements.append(Spacer(1, 0.18 * inch))
        elements.append(Paragraph(escape(conclusion), styles["body"]))

        elements.append(PageBreak())
        elements.append(self._build_section_heading("Verification Appendix", styles))
        elements.append(Spacer(1, 0.08 * inch))
        elements.extend(self._build_appendix_section(payload, verification_data, styles))

        doc.build(elements, onFirstPage=self._decorate_page, onLaterPages=self._decorate_page)
        return output_path, self.generate_sha256_hash(output_path)

    def build_verification_data(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        operation = payload["operation"]
        signature = payload["signature"]
        return {
            "verificationHeader": {
                "application": "CipherForge",
                "version": "Enterprise v2.0",
                "standard": "CF-V2.0",
                "certificate_id": signature["content_hash"][:16].upper(),
                "timestamp": operation["timestamp"],
            },
            "auditDetails": {
                "target": operation["target_name"],
                "target_type": operation["target_type"],
                "wipe_method": operation["wipe_method"].upper(),
                "timestamp": operation["timestamp"],
                "status": operation["status"],
                "verify": operation["verification"],
            },
            "cryptographicProof": {
                "verification_hash": signature["content_hash"],
                "block_signature": signature["block_signature"],
                "block_data": signature["block_data"],
            },
        }

    def save_verification_json(self, verification_data: Dict[str, Any], filename: str) -> None:
        with open(filename, "w", encoding="utf-8") as handle:
            json.dump(verification_data, handle, indent=4)

    def save_pdf_certificate(self, payload: Dict[str, Any], filename: str) -> Tuple[str, str]:
        return self.generate_pdf_certificate(payload, filename)

    def save_android_certificate(self, payload: Dict[str, Any], filename: str) -> None:
        with open(filename, "w", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=4)

    def _build_styles(self):
        sample = getSampleStyleSheet()
        sample.add(
            ParagraphStyle(
                "hero_brand",
                parent=sample["Heading1"],
                fontName="Helvetica-Bold",
                fontSize=28,
                leading=32,
                textColor=colors.HexColor(BRAND_COLOR),
                alignment=TA_CENTER,
                spaceAfter=4,
            )
        )
        sample.add(
            ParagraphStyle(
                "hero_title",
                parent=sample["Heading2"],
                fontName="Helvetica-Bold",
                fontSize=16,
                leading=20,
                alignment=TA_CENTER,
                textColor=colors.HexColor(BRAND_DARK),
                spaceAfter=8,
            )
        )
        sample.add(
            ParagraphStyle(
                "body",
                parent=sample["Normal"],
                fontName="Helvetica",
                fontSize=10.5,
                leading=14,
                alignment=TA_LEFT,
                textColor=colors.HexColor(BRAND_DARK),
            )
        )
        sample.add(
            ParagraphStyle(
                "muted",
                parent=sample["Normal"],
                fontName="Helvetica",
                fontSize=9,
                leading=12,
                alignment=TA_LEFT,
                textColor=colors.HexColor(TEXT_MUTED),
            )
        )
        sample.add(
            ParagraphStyle(
                "section_title",
                parent=sample["Heading3"],
                fontName="Helvetica-Bold",
                fontSize=11,
                leading=12,
                alignment=TA_LEFT,
                textColor=colors.white,
            )
        )
        sample.add(
            ParagraphStyle(
                "label",
                parent=sample["Normal"],
                fontName="Helvetica-Bold",
                fontSize=9.5,
                leading=12,
                textColor=colors.HexColor(BRAND_DARK),
            )
        )
        sample.add(
            ParagraphStyle(
                "value",
                parent=sample["Normal"],
                fontName="Helvetica",
                fontSize=9.5,
                leading=12,
                textColor=colors.HexColor(BRAND_DARK),
                wordWrap="CJK",
            )
        )
        sample.add(
            ParagraphStyle(
                "mono",
                parent=sample["Normal"],
                fontName="Courier",
                fontSize=8.5,
                leading=10,
                textColor=colors.HexColor(BRAND_DARK),
                wordWrap="CJK",
            )
        )
        sample.add(
            ParagraphStyle(
                "caption",
                parent=sample["Normal"],
                fontName="Helvetica",
                fontSize=8.5,
                leading=11,
                alignment=TA_CENTER,
                textColor=colors.HexColor(TEXT_MUTED),
            )
        )
        return sample

    def _build_cover_section(self, operation: Dict[str, Any], certificate_id: str, styles) -> list[Any]:
        status = str(operation.get("status", "PENDING")).upper()
        status_color = SUCCESS_COLOR if status == "SUCCESS" else DANGER_COLOR if status == "FAILED" else WARNING_COLOR
        issued_at = self._format_datetime(operation.get("timestamp"))
        intro = (
            "This document provides a formal audit record for a completed CipherForge sanitization workflow, "
            "including target information, execution details, verification evidence, and any pre-wipe AI review decisions."
        )
        return [
            Paragraph("CipherForge", styles["hero_brand"]),
            Paragraph("DATA SANITIZATION AUDIT CERTIFICATE", styles["hero_title"]),
            Paragraph(escape(intro), styles["body"]),
            Spacer(1, 0.12 * inch),
            self._build_metric_table(
                [
                    ("Certificate ID", certificate_id),
                    ("Issued", issued_at),
                    ("Status", f'<font color="{status_color}"><b>{escape(status)}</b></font>'),
                ],
                styles,
            ),
        ]

    def _build_summary_rows(self, payload: Dict[str, Any], certificate_id: str) -> list[tuple[str, str]]:
        operation = payload["operation"]
        return [
            ("Certificate ID", certificate_id),
            ("Application", str(operation.get("application", "CipherForge Enterprise v2.0"))),
            ("Operating Environment", str(operation.get("operating_system", "Unknown"))),
            ("Execution Window", self._format_execution_window(operation)),
            ("Duration", self._format_duration(operation)),
            ("Final Status", str(operation.get("status", "PENDING"))),
            ("Post-Wipe Verification", str(operation.get("verification", "N/A"))),
        ]

    def _build_operation_rows(self, payload: Dict[str, Any]) -> list[tuple[str, str]]:
        operation = payload["operation"]
        metadata_summary = self._format_metadata(operation.get("metadata", {}))
        rows = [
            ("Target Type", str(operation.get("target_type", "Unknown"))),
            ("Target Name", str(operation.get("target_name", "Unknown"))),
            ("Target Path", str(operation.get("path", "Unknown"))),
            ("Wipe Standard", self._normalize_wipe_method(operation.get("wipe_method", ""))),
            ("Overwrite Passes", str(operation.get("passes", "N/A"))),
            ("Ancillary Actions", self._format_actions(operation.get("ancillary_actions", ""))),
        ]
        if metadata_summary:
            rows.append(("Operation Metadata", metadata_summary))
        return rows

    def _build_ai_rows(self, ai_review: Dict[str, Any]) -> list[tuple[str, str]]:
        flagged_files = ai_review.get("flagged_files", [])
        issues = ai_review.get("issues_found", [])
        rows = [
            ("AI Risk Level", str(ai_review.get("risk_level", "LOW"))),
            ("AI Risk Score", str(ai_review.get("risk_score", 0))),
            ("Recommendation", str(ai_review.get("recommendation", "Allow wipe to proceed"))),
            ("Flagged File Count", str(len(flagged_files))),
        ]
        if flagged_files:
            rows.append(("Flagged Files", "\n".join(str(item) for item in flagged_files)))
        if issues:
            rows.append(("AI Findings", "\n".join(str(item) for item in issues)))
        return rows

    def _build_approval_rows(self, approval: Dict[str, Any]) -> list[tuple[str, str]]:
        return [
            ("Approval Required", "Yes"),
            ("Approved By", str(approval.get("approved_by", "authorized user"))),
            ("Approval Timestamp (UTC)", self._format_datetime(approval.get("approved_at"))),
        ]

    def _build_metric_table(self, rows: list[tuple[str, str]], styles) -> Table:
        cells = []
        for label, value in rows:
            cells.append(
                [
                    Paragraph(escape(label), styles["label"]),
                    Paragraph(value if value.startswith("<font") else escape(value), styles["value"]),
                ]
            )
        table = Table(cells, colWidths=[1.45 * inch, 5.75 * inch], hAlign="CENTER")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(SURFACE_LIGHT)),
                    ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(BORDER_COLOR)),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor(BORDER_COLOR)),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        return table

    def _build_section_heading(self, title: str, styles) -> Table:
        table = Table([[Paragraph(escape(title), styles["section_title"])]], colWidths=[7.0 * inch], hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor(BRAND_DARK)),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        return table

    def _build_key_value_table(self, rows: list[tuple[str, str]], styles) -> Table:
        table_rows = []
        for label, value in rows:
            label_paragraph = Paragraph(escape(label), styles["label"])
            value_style = styles["mono"] if self._should_use_mono(value) else styles["value"]
            value_paragraph = Paragraph(self._format_paragraph_value(value, mono=value_style is styles["mono"]), value_style)
            table_rows.append([label_paragraph, value_paragraph])

        table = Table(table_rows, colWidths=[2.0 * inch, 5.0 * inch], hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, -1), colors.white),
                    ("ROWBACKGROUNDS", (0, 0), (-1, -1), [colors.white, colors.HexColor(SURFACE_LIGHT)]),
                    ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(BORDER_COLOR)),
                    ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor(BORDER_COLOR)),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 7),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
                ]
            )
        )
        return table

    def _build_appendix_section(self, payload: Dict[str, Any], verification_data: Dict[str, Any], styles) -> list[Any]:
        signature = payload["signature"]
        operation = payload["operation"]
        appendix_elements: list[Any] = []

        if IS_SEGNO_AVAILABLE:
            qr_buffer = BytesIO(self.generate_qr_code(payload))
            qr_image = Image(qr_buffer, width=2.35 * inch, height=2.35 * inch)
            qr_caption = Paragraph(
                "Scan this QR code to validate the serialized verification proof included with this certificate.",
                styles["caption"],
            )
            qr_cell = Table([[qr_image], [qr_caption]], colWidths=[2.55 * inch], hAlign="LEFT")
            qr_cell.setStyle(TableStyle([("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        else:
            qr_cell = Paragraph("Install the 'segno' library to embed QR verification.", styles["body"])

        appendix_summary = self._build_key_value_table(
            [
                ("Certificate ID", signature["content_hash"][:16].upper()),
                ("Verification Timestamp", self._format_datetime(operation.get("timestamp"))),
                ("Proof Standard", str(verification_data.get("verificationHeader", {}).get("standard", "CF-V2.0"))),
                ("Target", str(operation.get("target_name", "Unknown"))),
            ],
            styles,
        )

        appendix_table = Table([[qr_cell, appendix_summary]], colWidths=[2.7 * inch, 4.3 * inch], hAlign="LEFT")
        appendix_table.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "TOP")]))
        appendix_elements.append(appendix_table)
        appendix_elements.append(Spacer(1, 0.2 * inch))
        appendix_elements.append(self._build_code_block("Verification SHA-256 Hash", signature["content_hash"], styles))
        appendix_elements.append(Spacer(1, 0.14 * inch))
        appendix_elements.append(self._build_code_block("Block Signature", signature["block_signature"], styles))
        appendix_elements.append(Spacer(1, 0.14 * inch))
        appendix_elements.append(
            self._build_code_block(
                "Block Record",
                json.dumps(signature["block_data"], indent=2, sort_keys=True, default=str),
                styles,
            )
        )
        return appendix_elements

    def _build_code_block(self, title: str, value: str, styles) -> Table:
        body = [
            [Paragraph(escape(title), styles["section_title"])],
            [Paragraph(self._format_paragraph_value(value, mono=True), styles["mono"])],
        ]
        table = Table(body, colWidths=[7.0 * inch], hAlign="LEFT")
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor(BRAND_DARK)),
                    ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor(SURFACE_LIGHT)),
                    ("BOX", (0, 0), (-1, -1), 1, colors.HexColor(BORDER_COLOR)),
                    ("LEFTPADDING", (0, 0), (-1, -1), 10),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                    ("TOPPADDING", (0, 0), (-1, -1), 8),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
                ]
            )
        )
        return table

    def _decorate_page(self, canvas, doc) -> None:
        canvas.saveState()
        width, _height = doc.pagesize
        canvas.setStrokeColor(colors.HexColor(BORDER_COLOR))
        canvas.setLineWidth(1)
        canvas.line(doc.leftMargin, 0.6 * inch, width - doc.rightMargin, 0.6 * inch)
        canvas.setFillColor(colors.HexColor(TEXT_MUTED))
        canvas.setFont("Helvetica", 8.5)
        canvas.drawString(doc.leftMargin, 0.42 * inch, "CipherForge Data Sanitization Audit Certificate")
        canvas.drawRightString(width - doc.rightMargin, 0.42 * inch, f"Page {doc.page}")
        canvas.restoreState()

    def _compress_ai_review(self, ai_review: Dict[str, Any]) -> Dict[str, Any]:
        return {
            "risk_level": ai_review.get("risk_level", "LOW"),
            "risk_score": ai_review.get("risk_score", 0),
            "recommendation": ai_review.get("recommendation", "Allow wipe to proceed"),
            "flagged_files": list(ai_review.get("flagged_files", []))[:10],
            "issues_found": list(ai_review.get("issues_found", []))[:6],
        }

    def _get_passes(self, method: str) -> int:
        return {"gutmann": 32, "dod": 3, "nist": 2}.get(method.lower(), 32)

    def _normalize_wipe_method(self, method: str) -> str:
        method_map = {
            "dod": "DoD 5220.22-M 3-Pass Overwrite",
            "gutmann": "Gutmann 32-Pass Overwrite",
            "nist": "NIST SP 800-88 Clear Procedure",
        }
        return method_map.get(str(method).lower(), str(method).upper() or "Unknown")

    def _format_datetime(self, value: Any) -> str:
        if value in (None, ""):
            return "N/A"
        if isinstance(value, (int, float)):
            return datetime.fromtimestamp(value).strftime("%Y-%m-%d %H:%M:%S")
        try:
            return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M:%S")
        except ValueError:
            return str(value)

    def _format_execution_window(self, operation: Dict[str, Any]) -> str:
        start = self._format_datetime(operation.get("start_ts"))
        end = self._format_datetime(operation.get("end_ts") or operation.get("timestamp"))
        return f"{start} to {end}"

    def _format_duration(self, operation: Dict[str, Any]) -> str:
        start = operation.get("start_ts")
        end = operation.get("end_ts")
        if not start or not end:
            return "N/A"
        duration_seconds = max(0, int(end - start))
        minutes, seconds = divmod(duration_seconds, 60)
        hours, minutes = divmod(minutes, 60)
        if hours:
            return f"{hours}h {minutes}m {seconds}s"
        if minutes:
            return f"{minutes}m {seconds}s"
        return f"{seconds}s"

    def _format_actions(self, value: Any) -> str:
        if isinstance(value, list):
            return "\n".join(str(item) for item in value)
        return str(value or "N/A")

    def _format_metadata(self, metadata: Dict[str, Any]) -> str:
        if not metadata:
            return ""
        return "\n".join(f"{key}: {value}" for key, value in metadata.items())

    def _should_use_mono(self, value: str) -> bool:
        compact = value.replace("\n", "")
        return len(compact) > 48 and " " not in compact

    def _format_paragraph_value(self, value: str, *, mono: bool) -> str:
        text = str(value or "N/A")
        escaped = escape(text)
        if mono:
            chunks = [escaped[index:index + 48] for index in range(0, len(escaped), 48)]
            return "<br/>".join(chunks)
        return escaped.replace("\n", "<br/>")
