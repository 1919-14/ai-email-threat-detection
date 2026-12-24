"""Small SVG diagram kit used to generate current-architecture diagrams.

The kit is intentionally dependency-free: diagrams are described as positioned
boxes/ellipses/stores plus labelled arrows, rendered to inline SVG, wrapped in a
self-contained HTML page, and screenshotted by ``scripts/render_diagrams.mjs``.
"""

from __future__ import annotations

import html
import itertools
import textwrap
from dataclasses import dataclass, field

TONES: dict[str, tuple[str, str, str]] = {
    # fill, stroke, text
    "slate": ("#f8fafc", "#64748b", "#0f172a"),
    "navy": ("#eff6ff", "#2563eb", "#1e3a8a"),
    "teal": ("#ecfdf5", "#0f766e", "#065f46"),
    "green": ("#f0fdf4", "#16a34a", "#166534"),
    "amber": ("#fffbeb", "#d97706", "#92400e"),
    "red": ("#fef2f2", "#dc2626", "#991b1b"),
    "violet": ("#f5f3ff", "#7c3aed", "#5b21b6"),
    "cyan": ("#ecfeff", "#0891b2", "#155e75"),
    "pink": ("#fdf2f8", "#db2777", "#9d174d"),
    "dark": ("#0f172a", "#0f172a", "#f8fafc"),
    "white": ("#ffffff", "#334155", "#0f172a"),
}

EDGE_COLORS: dict[str, str] = {
    "slate": "#475569",
    "navy": "#2563eb",
    "teal": "#0f766e",
    "green": "#15803d",
    "amber": "#b45309",
    "red": "#b91c1c",
    "violet": "#6d28d9",
    "cyan": "#0e7490",
    "pink": "#be185d",
}

FONT_STACK = '"Segoe UI", "Inter", "Helvetica Neue", Arial, "Noto Sans", sans-serif'


@dataclass
class Node:
    id: str
    x: float
    y: float
    w: float
    h: float
    title: str
    lines: list[str] = field(default_factory=list)
    tone: str = "slate"
    kind: str = "box"
    title_size: int = 21
    body_size: int = 16
    align: str = "center"


class Diagram:
    """Build one self-contained SVG diagram."""

    def __init__(
        self,
        width: int,
        height: int,
        title: str,
        subtitle: str = "",
        *,
        badge: str = "Phase 9 current architecture",
        background: str = "#ffffff",
    ) -> None:
        self.width = width
        self.height = height
        self.title = title
        self.subtitle = subtitle
        self.badge = badge
        self.background = background
        self.nodes: dict[str, Node] = {}
        self.edges: list[dict] = []
        self.notes: list[tuple[float, float, str]] = []
        self.regions: list[dict] = []

    def region(
        self,
        x: float,
        y: float,
        w: float,
        h: float,
        title: str = "",
        *,
        fill: str = "#f8fafc",
        stroke: str = "#94a3b8",
        dashed: bool = True,
        title_color: str = "#334155",
        title_size: int = 19,
        title_x: float | None = None,
        title_y: float | None = None,
        title_anchor: str = "start",
    ) -> None:
        self.regions.append(
            {
                "x": x,
                "y": y,
                "w": w,
                "h": h,
                "title": title,
                "fill": fill,
                "stroke": stroke,
                "dashed": dashed,
                "title_color": title_color,
                "title_size": title_size,
                "title_x": title_x,
                "title_y": title_y,
                "title_anchor": title_anchor,
            }
        )

    # -- primitives ---------------------------------------------------------
    def node(
        self,
        node_id: str,
        x: float,
        y: float,
        w: float,
        h: float,
        title: str,
        lines: list[str] | tuple[str, ...] = (),
        *,
        tone: str = "slate",
        kind: str = "box",
        title_size: int = 21,
        body_size: int = 16,
        align: str = "center",
    ) -> str:
        self.nodes[node_id] = Node(
            id=node_id,
            x=x,
            y=y,
            w=w,
            h=h,
            title=title,
            lines=list(lines),
            tone=tone,
            kind=kind,
            title_size=title_size,
            body_size=body_size,
            align=align,
        )
        return node_id

    def edge(
        self,
        src: str,
        dst: str,
        label: str = "",
        *,
        color: str = "slate",
        dashed: bool = False,
        src_anchor: str | None = None,
        dst_anchor: str | None = None,
        via: tuple[float, float] | None = None,
        offset: float = 0.0,
        width: float = 2.6,
        label_offset: tuple[float, float] = (0.0, -12.0),
        label_size: int = 14,
        arrow: bool = True,
    ) -> None:
        self.edges.append(
            {
                "type": "node",
                "src": src,
                "dst": dst,
                "label": label,
                "color": color,
                "dashed": dashed,
                "src_anchor": src_anchor,
                "dst_anchor": dst_anchor,
                "via": via,
                "offset": offset,
                "width": width,
                "label_offset": label_offset,
                "label_size": label_size,
                "arrow": arrow,
            }
        )

    def path(
        self,
        points: list[tuple[float, float]],
        label: str = "",
        *,
        color: str = "slate",
        dashed: bool = False,
        width: float = 2.6,
        label_offset: tuple[float, float] = (0.0, -12.0),
        label_size: int = 14,
        arrow: bool = True,
    ) -> None:
        self.edges.append(
            {
                "type": "path",
                "points": points,
                "label": label,
                "color": color,
                "dashed": dashed,
                "width": width,
                "label_offset": label_offset,
                "label_size": label_size,
                "arrow": arrow,
            }
        )

    # -- geometry -----------------------------------------------------------
    def _anchor(self, node: Node, which: str) -> tuple[float, float]:
        cx = node.x + node.w / 2
        cy = node.y + node.h / 2
        if which == "l":
            return node.x, cy
        if which == "r":
            return node.x + node.w, cy
        if which == "t":
            return cx, node.y
        if which == "b":
            return cx, node.y + node.h
        return cx, cy

    def _auto_anchor(self, a: Node, b: Node) -> tuple[str, str]:
        acx, acy = a.x + a.w / 2, a.y + a.h / 2
        bcx, bcy = b.x + b.w / 2, b.y + b.h / 2
        dx, dy = bcx - acx, bcy - acy
        if abs(dx) >= abs(dy) * 1.15:
            return ("r", "l") if dx >= 0 else ("l", "r")
        return ("b", "t") if dy >= 0 else ("t", "b")

    # -- text ---------------------------------------------------------------
    def _wrap_lines(self, node: Node, max_width: float) -> list[str]:
        approx_char = node.body_size * 0.56
        chars = max(8, int(max_width / approx_char))
        out: list[str] = []
        for raw in node.lines:
            if not raw:
                out.append("")
                continue
            out.extend(textwrap.wrap(raw, width=chars) or [""])
        return out

    # -- render -------------------------------------------------------------
    def render_svg(self) -> str:
        W, H = self.width, self.height
        parts: list[str] = []
        parts.append(
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" '
            f'viewBox="0 0 {W} {H}" font-family={FONT_STACK!r}>'
        )
        parts.append(
            """
<defs>
  <filter id="shadow" x="-20%" y="-20%" width="140%" height="140%">
    <feDropShadow dx="3" dy="4" stdDeviation="0" flood-color="#0f172a" flood-opacity="0.16"/>
  </filter>
  <filter id="softshadow" x="-20%" y="-20%" width="140%" height="140%">
    <feDropShadow dx="0" dy="5" stdDeviation="7" flood-color="#0f172a" flood-opacity="0.18"/>
  </filter>
  <pattern id="dots" width="26" height="26" patternUnits="userSpaceOnUse">
    <circle cx="2" cy="2" r="1.2" fill="#cbd5e1" opacity="0.55"/>
  </pattern>
"""
        )
        for name, hexcolor in EDGE_COLORS.items():
            parts.append(
                f'  <marker id="arrow-{name}" viewBox="0 0 10 10" refX="8.5" refY="5" '
                'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
                f'<path d="M 0 0 L 10 5 L 0 10 z" fill="{hexcolor}"/></marker>'
            )
        parts.append("</defs>")
        parts.append(
            f'<rect x="0" y="0" width="{W}" height="{H}" fill="{self.background}"/>'
        )
        # Title band
        parts.append(f'<rect x="0" y="0" width="{W}" height="118" fill="#f8fafc"/>')
        parts.append(f'<rect x="0" y="0" width="{W}" height="8" fill="#0f172a"/>')
        parts.append(
            f'<line x1="0" y1="118" x2="{W}" y2="118" stroke="#cbd5e1" stroke-width="2"/>'
        )
        parts.append(
            f'<text x="40" y="57" font-size="34" font-weight="800" fill="#0f172a">'
            f"{html.escape(self.title)}</text>"
        )
        if self.subtitle:
            parts.append(
                f'<text x="40" y="92" font-size="18" fill="#475569">'
                f"{html.escape(self.subtitle)}</text>"
            )
        if self.badge:
            bw = max(230, len(self.badge) * 9.2 + 36)
            parts.append(
                f'<rect x="{W - bw - 34}" y="30" width="{bw}" height="34" rx="17" '
                'fill="#0f172a"/>'
            )
            parts.append(
                f'<text x="{W - bw / 2 - 34}" y="53" text-anchor="middle" font-size="15" '
                f'font-weight="700" fill="#f8fafc">{html.escape(self.badge)}</text>'
            )
        # Subtle dotted field
        parts.append(
            f'<rect x="0" y="118" width="{W}" height="{H - 158}" fill="url(#dots)" opacity="0.55"/>'
        )
        # Regions are backgrounds (drawn before edges/nodes).
        for region in self.regions:
            dashed = ' stroke-dasharray="8 7"' if region["dashed"] else ""
            parts.append(
                f'<rect x="{region["x"]}" y="{region["y"]}" width="{region["w"]}" '
                f'height="{region["h"]}" rx="22" fill="{region["fill"]}" '
                f'stroke="{region["stroke"]}" stroke-width="2.5"{dashed} opacity="0.82"/>'
            )
            if region["title"]:
                tx = region.get("title_x")
                if tx is None:
                    tx = region["x"] + 22
                ty = region.get("title_y")
                if ty is None:
                    ty = region["y"] + 32
                anchor = region.get("title_anchor", "start")
                anchor_attr = "" if anchor == "start" else f' text-anchor="{anchor}"'
                parts.append(
                    f'<text x="{tx}" y="{ty}"{anchor_attr} '
                    f'font-size="{region["title_size"]}" font-weight="800" '
                    f'fill="{region["title_color"]}">{html.escape(region["title"])}</text>'
                )
        # Edges before nodes so arrowheads tuck under boxes
        for edge in self.edges:
            parts.append(self._render_edge(edge))
        for node in self.nodes.values():
            parts.append(self._render_node(node))
        # Footer
        parts.append(
            f'<rect x="0" y="{H - 40}" width="{W}" height="40" fill="#f8fafc"/>'
        )
        parts.append(
            f'<line x1="0" y1="{H - 40}" x2="{W}" y2="{H - 40}" stroke="#cbd5e1" stroke-width="1.5"/>'
        )
        parts.append(
            f'<text x="38" y="{H - 14}" font-size="14" fill="#64748b">'
            "MailSketch - AI-Powered Email Threat Detection, Geolocation &amp; Forensic Intelligence"
            "  |  current implementation (Phases 0-9)"
            "</text>"
        )
        parts.append(
            f'<text x="{W - 38}" y="{H - 14}" text-anchor="end" font-size="14" fill="#64748b">'
            "minor project - IIST Indore</text>"
        )
        parts.append("</svg>")
        return "\n".join(parts)

    def _render_edge(self, edge: dict) -> str:
        color_name = edge["color"]
        stroke = EDGE_COLORS.get(color_name, EDGE_COLORS["slate"])
        marker = f"url(#arrow-{color_name})"
        dash = ' stroke-dasharray="9 7"' if edge["dashed"] else ""
        label = edge.get("label", "")
        label_pos: tuple[float, float] | None = None
        if edge["type"] == "node":
            a = self.nodes[edge["src"]]
            b = self.nodes[edge["dst"]]
            sa = edge["src_anchor"]
            da = edge["dst_anchor"]
            if sa is None or da is None:
                auto_s, auto_d = self._auto_anchor(a, b)
                sa = sa or auto_s
                da = da or auto_d
            x1, y1 = self._anchor(a, sa)
            x2, y2 = self._anchor(b, da)
            # Small perpendicular offset for parallel arrows
            off = edge.get("offset", 0.0)
            if off:
                if sa in ("l", "r"):
                    y1 += off
                    y2 += off
                else:
                    x1 += off
                    x2 += off
            via = edge.get("via")
            if via is not None:
                d = f"M {x1:.1f} {y1:.1f} L {via[0]:.1f} {via[1]:.1f} L {x2:.1f} {y2:.1f}"
                label_pos = (via[0], via[1])
            elif sa in ("l", "r") or da in ("l", "r"):
                midx = (x1 + x2) / 2
                d = f"M {x1:.1f} {y1:.1f} C {midx:.1f} {y1:.1f} {midx:.1f} {y2:.1f} {x2:.1f} {y2:.1f}"
                label_pos = ((x1 + x2) / 2, (y1 + y2) / 2)
            else:
                midy = (y1 + y2) / 2
                d = f"M {x1:.1f} {y1:.1f} C {x1:.1f} {midy:.1f} {x2:.1f} {midy:.1f} {x2:.1f} {y2:.1f}"
                label_pos = ((x1 + x2) / 2, (y1 + y2) / 2)
        else:
            pts = edge["points"]
            d = "M " + " L ".join(f"{x:.1f} {y:.1f}" for x, y in pts)
            # Place the label at the halfway point along the polyline so long
            # routed arrows never push labels into a corner or off the canvas.
            lengths = [
                ((b[0] - a[0]) ** 2 + (b[1] - a[1]) ** 2) ** 0.5
                for a, b in itertools.pairwise(pts)
            ]
            total = sum(lengths)
            if total <= 0:
                label_pos = pts[0]
            else:
                target = total / 2
                travelled = 0.0
                label_pos = pts[-1]
                for (a, b), seg in zip(itertools.pairwise(pts), lengths, strict=False):
                    if travelled + seg >= target:
                        ratio = (target - travelled) / seg if seg else 0.0
                        label_pos = (
                            a[0] + (b[0] - a[0]) * ratio,
                            a[1] + (b[1] - a[1]) * ratio,
                        )
                        break
                    travelled += seg
        marker_attr = f' marker-end="{marker}"' if edge.get("arrow", True) else ""
        out = [
            (
                f'<path d="{d}" fill="none" stroke="{stroke}" stroke-width="{edge["width"]}" '
                f'stroke-linecap="round" stroke-linejoin="round"{dash}{marker_attr}/>'
            )
        ]
        if label and label_pos is not None:
            lx = label_pos[0] + edge["label_offset"][0]
            ly = label_pos[1] + edge["label_offset"][1]
            fs = edge["label_size"]
            approx_w = max(38, len(label) * fs * 0.55 + 16)
            out.append(
                f'<rect x="{lx - approx_w / 2:.1f}" y="{ly - fs - 4:.1f}" width="{approx_w:.1f}" '
                f'height="{fs + 10}" rx="7" fill="#ffffff" opacity="0.92" stroke="#e2e8f0"/>'
            )
            out.append(
                f'<text x="{lx:.1f}" y="{ly:.1f}" text-anchor="middle" font-size="{fs}" '
                f'font-weight="600" fill="{stroke}">{html.escape(label)}</text>'
            )
        return "\n".join(out)

    def _render_node(self, node: Node) -> str:
        fill, stroke, text = TONES.get(node.tone, TONES["slate"])
        x, y, w, h = node.x, node.y, node.w, node.h
        parts: list[str] = []
        if node.kind == "oval":
            parts.append(
                f'<ellipse cx="{x + w / 2}" cy="{y + h / 2}" rx="{w / 2}" ry="{h / 2}" '
                f'fill="{fill}" stroke="{stroke}" stroke-width="2.6" filter="url(#shadow)"/>'
            )
        elif node.kind == "diamond":
            pts = [
                (x + w / 2, y),
                (x + w, y + h / 2),
                (x + w / 2, y + h),
                (x, y + h / 2),
            ]
            shape = " ".join(f"{px:.1f},{py:.1f}" for px, py in pts)
            parts.append(
                f'<polygon points="{shape}" fill="{fill}" stroke="{stroke}" '
                'stroke-width="2.6" filter="url(#shadow)"/>'
            )
        elif node.kind == "store":
            # Cylinder-like box
            parts.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="12" fill="{fill}" '
                f'stroke="{stroke}" stroke-width="2.6" filter="url(#shadow)"/>'
            )
            parts.append(
                f'<rect x="{x}" y="{y}" width="12" height="{h}" rx="6" fill="{stroke}" opacity="0.85"/>'
            )
        elif node.kind == "actor":
            parts.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="16" fill="{fill}" '
                f'stroke="{stroke}" stroke-width="2.6" filter="url(#shadow)"/>'
            )
        else:
            parts.append(
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="14" fill="{fill}" '
                f'stroke="{stroke}" stroke-width="2.6" filter="url(#shadow)"/>'
            )
        # Content layout
        if node.kind == "actor":
            cx = x + w / 2
            top = y + 22
            parts.append(
                f'<circle cx="{cx}" cy="{top}" r="15" fill="none" stroke="{stroke}" stroke-width="3"/>'
            )
            parts.append(
                f'<path d="M {cx} {top + 15} L {cx} {top + 54} M {cx - 22} {top + 30} '
                f"L {cx + 22} {top + 30} M {cx} {top + 54} L {cx - 18} {top + 82} "
                f'M {cx} {top + 54} L {cx + 18} {top + 82}" fill="none" '
                f'stroke="{stroke}" stroke-width="3" stroke-linecap="round"/>'
            )
            title_y = y + h - 24
            parts.append(
                f'<text x="{cx}" y="{title_y}" text-anchor="middle" font-size="{node.title_size}" '
                f'font-weight="800" fill="{text}">{html.escape(node.title)}</text>'
            )
            return "\n".join(parts)
        pad_x = 18
        inner_w = w - pad_x * 2 - (12 if node.kind == "store" else 0)
        text_x = x + pad_x + (8 if node.kind == "store" else 0)
        anchor = "middle" if node.align == "center" else "start"
        if node.align == "center":
            text_x = x + w / 2 + (6 if node.kind == "store" else 0)
        title_lines = textwrap.wrap(
            node.title, width=max(10, int(inner_w / (node.title_size * 0.57)))
        )
        title_lines = title_lines or [node.title]
        body_lines = self._wrap_lines(node, inner_w) if node.lines else []
        title_lh = node.title_size + 5
        body_lh = node.body_size + 5
        total_h = len(title_lines) * title_lh + (
            len(body_lines) * body_lh + 8 if body_lines else 0
        )
        start_y = y + max(12, (h - total_h) / 2) + node.title_size
        cy = start_y
        for line in title_lines:
            parts.append(
                f'<text x="{text_x}" y="{cy:.1f}" text-anchor="{anchor}" '
                f'font-size="{node.title_size}" font-weight="800" fill="{text}">'
                f"{html.escape(line)}</text>"
            )
            cy += title_lh
        if body_lines:
            cy += 3
            for line in body_lines:
                if line:
                    parts.append(
                        f'<text x="{text_x}" y="{cy:.1f}" text-anchor="{anchor}" '
                        f'font-size="{node.body_size}" fill="{text}" opacity="0.94">'
                        f"{html.escape(line)}</text>"
                    )
                cy += body_lh
        return "\n".join(parts)

    def render_html(self) -> str:
        svg = self.render_svg()
        return (
            "<!doctype html><html><head><meta charset='utf-8'><style>"
            "html,body{margin:0;padding:0;background:#ffffff;}"
            f"svg{{display:block;width:{self.width}px;height:{self.height}px;}}"
            "</style></head><body>"
            f"{svg}</body></html>"
        )
