#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# LinSpectacles - Linux Inspection Suite
# Copyright (C) 2026 brunonlinespace
# GPL-3.0-or-later

APPLET_ID = 'linspectacles-cgroups-inspector'
APPLET_NAME = 'Cgroups Inspector'
APPLET_VERSION = '0.0.8'
APPLET_AUTHOR = 'brunonlinespace'

from datetime import datetime
from pathlib import Path

from PyQt6.QtCore import QSettings, Qt, QUrl
from PyQt6.QtGui import QColor, QKeySequence, QPixmap, QShortcut, QTextCharFormat, QTextCursor
from PyQt6.QtWidgets import (
    QAbstractItemView, QApplication, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog,
    QHBoxLayout, QHeaderView, QLabel, QLineEdit, QMenu, QMessageBox, QPushButton,
    QFrame, QSplitter, QTabWidget, QTextEdit, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget
)

# Support both Suite/package import and direct ``python3 applet.py`` execution.
# Direct execution has no parent package, so import the sibling modules locally;
# normal Suite/package loading keeps the package-relative imports.
if __package__:
    from ._support import (
        STANDALONE_STYLESHEET, MetadataHighlighter, apply_metadata_font,
        export_records_dialog, metadata_font_from_string, metadata_font_qss,
    )
    from .cgroups_data import collect_cgroup_details, file_state_text, format_bytes, key_values_for, scan_hierarchy
else:
    from _support import (
        STANDALONE_STYLESHEET, MetadataHighlighter, apply_metadata_font,
        export_records_dialog, metadata_font_from_string, metadata_font_qss,
    )
    from cgroups_data import collect_cgroup_details, file_state_text, format_bytes, key_values_for, scan_hierarchy


_COLUMNS = [
    ('cgroup', 'Cgroup', 330),
    ('processes', 'Processes', 90),
    ('threads', 'Threads', 90),
    ('controllers', 'Controllers', 190),
    ('cpu_limit', 'CPU Limit', 150),
    ('memory_limit', 'Memory Limit', 140),
    ('pids_limit', 'PIDs Limit', 110),
]
_DEFAULT_HIDDEN = {'threads'}
_CONTROLLER_FILTERS = ['All Controllers', 'CPU', 'CPUSet', 'Memory', 'I/O', 'PIDs', 'Other']
_STATE_FILTERS = ['All', 'Populated', 'Empty', 'Frozen']


def _detail_canvas(owner):
    widget = QTextEdit()
    widget.setReadOnly(True)
    widget.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    font = getattr(owner, '_metadata_font', None)
    font_rule = metadata_font_qss(font) if font is not None else ''
    if font is not None:
        widget.setFont(font)
        widget.document().setDefaultFont(font)
        widget.setCurrentFont(font)
    widget.setStyleSheet(
        'QTextEdit { '
        f'{font_rule} '
        'background-color: #151719; color: #dcdcdc; border: 1px solid #333333; '
        '}'
    )
    return widget


def _metadata_canvas(owner):
    widget = QTextEdit()
    widget.setReadOnly(True)
    widget.setLineWrapMode(QTextEdit.LineWrapMode.WidgetWidth)
    widget._conventional_metadata = True
    font = getattr(owner, '_metadata_font', None)
    if font is not None:
        widget.setFont(font)
        widget.document().setDefaultFont(font)
    else:
        apply_metadata_font(widget)
    widget.setStyleSheet(
        'QTextEdit { '
        'background: #1e1e1e; color: #dcdcdc; border: 1px solid #666; '
        f'{metadata_font_qss(widget.font())} '
        '}'
    )
    widget.metadata_highlighter = MetadataHighlighter(widget.document())
    return widget


def _formats():
    key = QTextCharFormat(); key.setForeground(QColor('#9cdcfe')); key.setFontWeight(600)
    value = QTextCharFormat(); value.setForeground(QColor('#dcdcdc'))
    return key, value


def _append_heading(widget, text):
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.End)
    conventional = bool(getattr(widget, '_conventional_metadata', False))
    if cursor.position() > 0:
        cursor.insertText('\n')
    if conventional:
        cursor.insertText(f'--- {text} ---\n')
    else:
        key, _value = _formats()
        cursor.insertText(str(text) + '\n', key)
    widget.setTextCursor(cursor)


def _append_property(widget, key_text, value_text):
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.End)
    text = 'Not reported' if value_text is None or value_text == '' else str(value_text)
    if bool(getattr(widget, '_conventional_metadata', False)):
        cursor.insertText(f'{key_text}: {text}\n')
    else:
        key, value = _formats()
        cursor.insertText(f'{key_text}: ', key)
        cursor.insertText(text + '\n', value)
    widget.setTextCursor(cursor)


def _append_lines(widget, lines):
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.End)
    conventional = bool(getattr(widget, '_conventional_metadata', False))
    if conventional:
        for line in lines:
            cursor.insertText(str(line) + '\n')
    else:
        _key, value = _formats()
        for line in lines:
            cursor.insertText(str(line) + '\n', value)
    widget.setTextCursor(cursor)


def _friendly_state(item):
    return file_state_text(item)


def _state_label(state):
    return file_state_text({'state': state or 'not-exposed', 'value': '', 'error': ''})


def _populate_sources(widget, snapshot=None):
    widget.clear()
    groups = [
        ('Hierarchy Discovery', [
            '/proc/self/mountinfo',
            'The applet locates the cgroup2 mount visible from the current mount namespace instead of assuming a fixed mount point.',
            '/proc/self/ns/mnt',
            'Visibility is namespace-dependent. A container or restricted environment may expose only a subtree of the host hierarchy.',
        ]),
        ('Cgroup v2 Core', [
            'cgroup.controllers, cgroup.subtree_control, cgroup.procs, cgroup.threads, cgroup.events, cgroup.stat, cgroup.type and related cgroup.* files.',
            'Controller availability and subtree delegation are displayed separately and are never treated as synonyms.',
        ]),
        ('Controller State', [
            'cpu.*, cpuset.*, memory.*, io.*, pids.* and other controller files where exposed by the selected cgroup.',
            'Deep controller state is acquired only for the selected cgroup, not for every node during the hierarchy scan.',
        ]),
        ('Pressure and Membership Context', [
            'cpu.pressure, memory.pressure, io.pressure',
            '/proc/<pid>/comm for selected-cgroup member names',
            'Per-cgroup PSI is contextual here; Kernel Pressure remains the dedicated pressure inspector.',
        ]),
        ('Boundaries', [
            'No cgroup creation/removal, process migration, controller enablement, limit changes, freeze/kill, systemd control, privilege escalation, background polling, rate calculation, tracing or eBPF.',
            'This release is cgroup v2-only. Additional cgroup v1 mounts are reported but never merged into the v2 object model.',
        ]),
    ]
    for heading, lines in groups:
        _append_heading(widget, heading)
        for line in lines:
            _append_property(widget, 'Source' if str(line).startswith('/') or str(line).endswith('.*') else 'Note', line)
    if snapshot:
        _append_heading(widget, 'Current Snapshot')
        mount = snapshot.get('mount') or {}
        _append_property(widget, 'Cgroup v2 Mount', mount.get('mount_point') or 'Not available')
        _append_property(widget, 'Mount Namespace', snapshot.get('mount_namespace') or 'Not reported')
        _append_property(widget, 'Visible Cgroups', len(snapshot.get('records') or []))
        v1_mounts = list(snapshot.get('v1_mounts') or [])
        _append_property(widget, 'Additional v1 Mounts', len(v1_mounts))
        for v1 in v1_mounts:
            point = v1.get('mount_point') or 'Not reported'
            source = v1.get('source') or 'Not reported'
            _append_property(widget, 'Cgroup v1 Mount', f'{point} (source: {source})')
    cursor = widget.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.Start); widget.setTextCursor(cursor)
    widget.verticalScrollBar().setValue(0)


class CgroupsOptionsDialog(QDialog):
    def __init__(self, owner):
        super().__init__(owner)
        self.owner = owner
        self.setWindowTitle('Options — Cgroups Inspector')
        self.resize(940, 690)
        root = QVBoxLayout(self)
        tabs = QTabWidget(); root.addWidget(tabs, 1)

        appearance = QWidget(); al = QVBoxLayout(appearance); al.setContentsMargins(12,12,12,12); al.setSpacing(10)
        h = QLabel('Record details'); f = h.font(); f.setBold(True); h.setFont(f); al.addWidget(h)
        note = QLabel('Choose how the hierarchy and Metadata Details are arranged. Right-click a column header to show or hide columns.')
        note.setWordWrap(True); al.addWidget(note)
        row = QHBoxLayout(); row.addWidget(QLabel('Record details layout:'))
        self.orientation = QComboBox(); self.orientation.addItems(['Horizontal','Vertical']); self.orientation.setCurrentText(owner.details_orientation.title())
        self.orientation.currentTextChanged.connect(lambda text: owner.set_details_orientation(str(text).lower(), persist=True))
        row.addWidget(self.orientation); row.addStretch(1); al.addLayout(row)
        self.show_metadata = QCheckBox('Show Metadata Details panel (F3)'); self.show_metadata.setChecked(owner.metadata_panel_visible)
        self.show_metadata.toggled.connect(lambda checked: owner.set_metadata_panel_visible(bool(checked), persist=True)); al.addWidget(self.show_metadata)
        shortcuts = QLabel('Shortcuts: F3 hides/restores Metadata Details; Shift+F5 refreshes the hierarchy; Ctrl+L toggles Horizontal/Vertical; Ctrl+/ opens Options.')
        shortcuts.setWordWrap(True); al.addWidget(shortcuts); al.addStretch(1)
        tabs.addTab(appearance, 'Appearance')

        sources = QWidget(); sl = QVBoxLayout(sources); sl.setContentsMargins(12,12,12,12); sl.setSpacing(10)
        sh = QLabel('Data Sources'); sf = sh.font(); sf.setBold(True); sf.setPointSize(max(11, sf.pointSize())); sh.setFont(sf); sl.addWidget(sh)
        sn = QLabel('Direct Linux cgroupfs/procfs interfaces used by this read-only cgroup v2 inspector.'); sn.setWordWrap(True); sl.addWidget(sn)
        self.sources_text = _detail_canvas(owner); _populate_sources(self.sources_text, owner.snapshot); sl.addWidget(self.sources_text, 1)
        tabs.addTab(sources, 'Sources')

        export = QWidget(); el = QVBoxLayout(export); el.setContentsMargins(12,12,12,12); el.setSpacing(10)
        eh = QLabel('Export'); ef = eh.font(); ef.setBold(True); eh.setFont(ef); el.addWidget(eh)
        en = QLabel('Export uses only the hierarchy and selected-cgroup details already acquired in this session. Export never refreshes or opens additional controller files.')
        en.setWordWrap(True); el.addWidget(en)
        self.export_hierarchy = QCheckBox('Hierarchy snapshot'); self.export_hierarchy.setChecked(True); el.addWidget(self.export_hierarchy)
        self.export_details = QCheckBox('Selected Metadata Details (if already acquired)'); self.export_details.setChecked(True); el.addWidget(self.export_details)
        el.addStretch(1)
        erow = QHBoxLayout(); erow.addStretch(1); eb = QPushButton('Export Selected Data...'); eb.clicked.connect(self._export); erow.addWidget(eb); el.addLayout(erow)
        tabs.addTab(export, 'Export')

        # About — follows Scheduler Inspector authority, with LinSpectacles identity.
        about = QWidget()
        about_layout = QVBoxLayout(about)
        about_layout.setContentsMargins(24, 20, 24, 18)
        about_layout.setSpacing(8)

        icon_label = QLabel()
        icon_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_label.setFixedSize(112, 112)
        icon_path = Path(__file__).resolve().parent / "icon.png"
        if icon_path.is_file():
            pix = QPixmap(str(icon_path))
            if not pix.isNull():
                icon_label.setPixmap(
                    pix.scaled(
                        112,
                        112,
                        Qt.AspectRatioMode.KeepAspectRatio,
                        Qt.TransformationMode.SmoothTransformation,
                    )
                )
        about_layout.addWidget(icon_label, alignment=Qt.AlignmentFlag.AlignHCenter)

        name = QLabel("<h2 style='margin:0'>Cgroups Inspector</h2>")
        name.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(name)

        version = QLabel(f"Version {APPLET_VERSION}")
        version.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(version)

        slogan = QLabel("<b>Expose. Explore. Explain.</b>")
        slogan.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(slogan)

        desc = QLabel(
            "A read-only LinSpectacles applet for inspecting the cgroup v2 hierarchy, controllers, "
            "limits, accounting, membership, events, and per-cgroup pressure visible to the current process."
        )
        desc.setWordWrap(True)
        desc.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(desc)

        details = QLabel(
            "<b>Build:</b> Standalone LinSpectacles applet<br>"
            "<b>Organisation ID:</b> "
            "<a href='https://github.com/linspectacles/'>linspectacles</a><br>"
            f"<b>Applet ID:</b> {APPLET_ID}"
        )
        details.setWordWrap(True)
        details.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextBrowserInteraction
            | Qt.TextInteractionFlag.TextSelectableByMouse
        )
        details.setOpenExternalLinks(True)
        details.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(details)

        copyright_label = QLabel(
            "Copyright © 2026 "
            "<a href='https://github.com/brunonlinespace'>brunonlinespace</a>"
        )
        copyright_label.setOpenExternalLinks(True)
        copyright_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(copyright_label)

        license_label = QLabel("Licensed under GNU GPLv3 or later.")
        license_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(license_label)

        readme_url = QUrl.fromLocalFile(
            str(Path(__file__).resolve().parent.parent / "README.md")
        ).toString()
        license_url = QUrl.fromLocalFile(
            str(Path(__file__).resolve().parent.parent / "LICENSE")
        ).toString()
        links = QLabel(
            f"<a href='{readme_url}'>README</a> "
            "&nbsp;·&nbsp; "
            f"<a href='{license_url}'>License</a> "
            "&nbsp;·&nbsp; "
            "<a href='https://github.com/linspectacles/cgroups-inspector'>Repository</a>"
        )
        links.setOpenExternalLinks(True)
        links.setAlignment(Qt.AlignmentFlag.AlignCenter)
        about_layout.addWidget(links)
        about_layout.addStretch(1)
        tabs.addTab(about, "About")

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Close); buttons.rejected.connect(self.reject); root.addWidget(buttons)

    def _export(self):
        self.owner.export_selected_data(self.export_hierarchy.isChecked(), self.export_details.isChecked(), self)


class CgroupsInspectorTab(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        self._settings = QSettings('brunonlinespace', 'Cgroups Inspector')
        self._metadata_font = metadata_font_from_string('')
        self.snapshot = None
        self.records = []
        self.records_by_path = {}
        self.detail_cache = {}
        self.details_orientation = 'horizontal'
        self.metadata_panel_visible = True
        self._hidden_columns = set(_DEFAULT_HIDDEN)
        self._host_column_callback = None
        self._build_ui()
        self._load_ui_state()
        self._install_shortcuts()
        self.refresh_hierarchy()

    def _build_ui(self):
        root = QVBoxLayout(self); root.setContentsMargins(12,12,12,12); root.setSpacing(10)
        top = QHBoxLayout()
        self.stats_label = QLabel('Total Cgroups: 0'); f = self.stats_label.font(); f.setBold(True); f.setPointSize(max(f.pointSize(),11)); self.stats_label.setFont(f)
        top.addWidget(self.stats_label); top.addStretch(1)
        self.refresh_btn = QPushButton('Refresh'); self.refresh_btn.clicked.connect(self.refresh_hierarchy); top.addWidget(self.refresh_btn)
        self.options_btn = QPushButton('Options...'); self.options_btn.clicked.connect(self.show_options); top.addWidget(self.options_btn)
        root.addLayout(top)

        filters = QHBoxLayout()
        lab = QLabel('Search:'); lab.setStyleSheet('font-weight:600;'); filters.addWidget(lab)
        self.search_entry = QLineEdit(); self.search_entry.setPlaceholderText('Search cgroup paths...'); self.search_entry.setMaximumWidth(300); self.search_entry.textChanged.connect(self.apply_filters); filters.addWidget(self.search_entry)
        clab = QLabel('Controller:'); clab.setStyleSheet('font-weight:600;'); filters.addWidget(clab)
        self.controller_combo = QComboBox(); self.controller_combo.addItems(_CONTROLLER_FILTERS); self.controller_combo.currentTextChanged.connect(self.apply_filters); filters.addWidget(self.controller_combo)
        slab = QLabel('State:'); slab.setStyleSheet('font-weight:600;'); filters.addWidget(slab)
        self.state_combo = QComboBox(); self.state_combo.addItems(_STATE_FILTERS); self.state_combo.currentTextChanged.connect(self.apply_filters); filters.addWidget(self.state_combo)
        self.filter_status = QLabel(''); ff = self.filter_status.font(); ff.setItalic(True); self.filter_status.setFont(ff); filters.addWidget(self.filter_status)
        filters.addStretch(1); root.addLayout(filters)

        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.tree = QTreeWidget(); self.tree.setColumnCount(len(_COLUMNS)); self.tree.setHeaderLabels([c[1] for c in _COLUMNS]); self.tree.setRootIsDecorated(True); self.tree.setAlternatingRowColors(False); self.tree.setUniformRowHeights(True); self.tree.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        header = self.tree.header(); header.setSectionsMovable(False); header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu); header.customContextMenuRequested.connect(self._column_menu)
        for i, (_cid,_label,width) in enumerate(_COLUMNS): self.tree.setColumnWidth(i, width)
        header.sectionResized.connect(self._column_resized)
        self.tree.currentItemChanged.connect(self._selection_changed)
        self.splitter.addWidget(self.tree)
        panel = QWidget(); pl = QVBoxLayout(panel); pl.setContentsMargins(8,0,0,0); pl.setSpacing(6)
        mlabel = QLabel('Metadata Details'); mf = mlabel.font(); mf.setBold(True); mf.setPointSize(max(mf.pointSize(), 11)); mlabel.setFont(mf); pl.addWidget(mlabel)
        self.info_text = _metadata_canvas(self); pl.addWidget(self.info_text,1)
        self.splitter.addWidget(panel); self.splitter.setStretchFactor(0, 1); self.splitter.setStretchFactor(1, 1); self.splitter.setSizes([620,700]); root.addWidget(self.splitter,1)

        self.status_lbl = QLabel("Ready - Select an item to inspect properties.")
        status_font = self.status_lbl.font()
        status_font.setItalic(True)
        self.status_lbl.setFont(status_font)
        self.status_lbl.setFrameShape(QFrame.Shape.NoFrame)
        self.status_lbl.setContentsMargins(4, 4, 4, 4)
        root.addWidget(self.status_lbl)

    def apply_host_settings(self, settings=None, column_visibility_callback=None):
        settings = settings or {}
        self._host_column_callback = column_visibility_callback if callable(column_visibility_callback) else None
        font_string = settings.get('metadata_font', '')
        self._metadata_font = apply_metadata_font(self.info_text, font_string)
        self.info_text.setStyleSheet(
            'QTextEdit { background: #1e1e1e; color: #dcdcdc; border: 1px solid #666; '
            f'{metadata_font_qss(self._metadata_font)} }}'
        )
        hidden = {str(item) for item in settings.get('hidden_columns', [])}
        if hidden:
            # Accept both plain IDs and optional applet-prefixed IDs.
            clean = set()
            for item in hidden:
                clean.add(item.split(':',1)[-1])
            self._hidden_columns = clean
        self._apply_hidden_columns()

    def _install_shortcuts(self):
        for seq, handler in [('F3', self.toggle_metadata_panel), ('Ctrl+L', self.toggle_details_orientation), ('Shift+F5', self.refresh_hierarchy), ('Ctrl+/', self.show_options)]:
            shortcut = QShortcut(QKeySequence(seq), self); shortcut.setContext(Qt.ShortcutContext.WidgetWithChildrenShortcut); shortcut.activated.connect(handler)
            setattr(self, '_shortcut_' + seq.replace('+','_').replace('/','slash'), shortcut)

    def _load_ui_state(self):
        orientation = str(self._settings.value('details_orientation', 'horizontal') or 'horizontal').lower()
        self.set_details_orientation(orientation if orientation in {'horizontal','vertical'} else 'horizontal', persist=False)
        visible = self._settings.value('metadata_panel_visible', True)
        if isinstance(visible, str): visible = visible.lower() not in {'0','false','no','off'}
        self.set_metadata_panel_visible(bool(visible), persist=False)
        raw_hidden = self._settings.value('hidden_columns', None)
        if raw_hidden is not None:
            if isinstance(raw_hidden, str): raw_hidden = [raw_hidden]
            self._hidden_columns = {str(x) for x in raw_hidden}
        self._apply_hidden_columns()
        for i, (cid,_label,width) in enumerate(_COLUMNS):
            saved = self._settings.value(f'column_width/{cid}', width)
            try: self.tree.setColumnWidth(i, max(40, int(saved)))
            except Exception: pass

    def set_status(self, text): self.status_lbl.setText(str(text))

    def set_metadata_panel_visible(self, visible, *, persist=True):
        self.metadata_panel_visible = bool(visible); panel = self.splitter.widget(1)
        if panel is not None: panel.setVisible(self.metadata_panel_visible)
        if persist: self._settings.setValue('metadata_panel_visible', self.metadata_panel_visible); self._settings.sync()

    def toggle_metadata_panel(self): self.set_metadata_panel_visible(not self.metadata_panel_visible, persist=True)

    def set_details_orientation(self, orientation, *, persist=True):
        orientation = str(orientation or 'horizontal').lower(); orientation = orientation if orientation in {'horizontal','vertical'} else 'horizontal'; self.details_orientation = orientation
        panel = self.splitter.widget(1); layout = panel.layout() if panel else None
        if orientation == 'vertical':
            self.splitter.setOrientation(Qt.Orientation.Vertical)
            if layout: layout.setContentsMargins(0,8,0,0)
            self.splitter.setSizes([430,330])
        else:
            self.splitter.setOrientation(Qt.Orientation.Horizontal)
            if layout: layout.setContentsMargins(8,0,0,0)
            self.splitter.setSizes([620,700])
        if persist: self._settings.setValue('details_orientation', orientation); self._settings.sync()

    def toggle_details_orientation(self): self.set_details_orientation('vertical' if self.details_orientation == 'horizontal' else 'horizontal', persist=True)

    def _column_resized(self, index, _old, new):
        if 0 <= index < len(_COLUMNS): self._settings.setValue(f'column_width/{_COLUMNS[index][0]}', int(new))

    def _column_menu(self, pos):
        menu = QMenu(self.tree)
        for index, (cid,label,_width) in enumerate(_COLUMNS):
            action = menu.addAction(label); action.setCheckable(True); action.setChecked(not self.tree.isColumnHidden(index))
            action.triggered.connect(lambda checked, idx=index, key=cid: self._set_column_visible(idx, key, checked))
        menu.exec(self.tree.header().mapToGlobal(pos))

    def _set_column_visible(self, index, cid, visible):
        if not visible and sum(not self.tree.isColumnHidden(i) for i in range(len(_COLUMNS))) <= 1:
            self.set_status('At least one column must remain visible.'); return
        self.tree.setColumnHidden(index, not visible)
        if visible: self._hidden_columns.discard(cid)
        else: self._hidden_columns.add(cid)
        self._settings.setValue('hidden_columns', sorted(self._hidden_columns)); self._settings.sync(); self._update_header_modes()
        if callable(self._host_column_callback): self._host_column_callback(sorted(self._hidden_columns))

    def _apply_hidden_columns(self):
        if not hasattr(self, 'tree'): return
        known = {c[0] for c in _COLUMNS}; self._hidden_columns = {c for c in self._hidden_columns if c in known}
        if len(self._hidden_columns) >= len(_COLUMNS): self._hidden_columns.discard('cgroup')
        for i,(cid,_l,_w) in enumerate(_COLUMNS): self.tree.setColumnHidden(i, cid in self._hidden_columns)
        self._update_header_modes()

    def _update_header_modes(self):
        header = self.tree.header(); visible = [i for i in range(len(_COLUMNS)) if not self.tree.isColumnHidden(i)]
        if not visible: return
        last = visible[-1]
        for i in visible: header.setSectionResizeMode(i, QHeaderView.ResizeMode.Stretch if i == last else QHeaderView.ResizeMode.Interactive)

    def refresh_hierarchy(self):
        selected_path = self.current_record().get('path') if self.current_record() else None
        self.set_status('Scanning cgroup v2 hierarchy...'); QApplication.processEvents()
        try: snapshot = scan_hierarchy()
        except Exception as exc:
            self.set_status(f'Failed to inspect cgroups: {exc}'); return
        self.snapshot = snapshot; self.records = list(snapshot.get('records') or []); self.records_by_path = {r['path']: r for r in self.records}; self.detail_cache = {}
        self.stats_label.setText(f'Total Cgroups: {len(self.records)}')
        self.apply_filters(select_path=selected_path)
        if snapshot.get('supported'):
            changed = int(snapshot.get('changed_during_scan') or 0); perms = int(snapshot.get('permission_issues') or 0)
            suffix = ''
            if changed: suffix += f' · {changed} changed during scan'
            if perms: suffix += f' · {perms} permission-limited'
            self.set_status(f'Refreshed cgroup v2 hierarchy: {len(self.records)} cgroup(s){suffix}.')
        else:
            self.info_text.clear(); self._render_unavailable(snapshot)
            self.set_status(snapshot.get('error') or 'Cgroup v2 hierarchy not available.')

    def _controller_match(self, record, selected):
        if selected == 'All Controllers': return True
        key = {'CPU':'cpu','CPUSet':'cpuset','Memory':'memory','I/O':'io','PIDs':'pids','Other':'other'}.get(selected)
        if not key: return True
        return key in (record.get('controllers') or []) or bool((record.get('controller_presence') or {}).get(key))

    def _state_match(self, record, selected):
        if selected == 'All': return True
        populated = record.get('populated'); frozen = record.get('frozen')
        if selected == 'Populated': return str(populated) == '1'
        if selected == 'Empty': return str(populated) == '0'
        if selected == 'Frozen': return str(frozen) == '1'
        return True

    def _search_match(self, record, query):
        if not query:
            return True
        values = [
            record.get('path',''), record.get('name',''), record.get('systemd_unit_context',''),
            record.get('systemd_slice_context',''), ' '.join(record.get('controllers') or []),
        ]
        # Search may use resolved member names only when details for this cgroup have
        # already been acquired. It must never trigger /proc reads or a hierarchy scan.
        cached = self.detail_cache.get(record.get('path')) or {}
        membership = cached.get('membership') or {}
        values.extend(member.get('comm', '') for member in (membership.get('processes') or []))
        return any(query in str(v).lower() for v in values)

    def _matching_paths(self):
        query = self.search_entry.text().strip().lower(); controller = self.controller_combo.currentText(); state = self.state_combo.currentText()
        direct = {r['path'] for r in self.records if self._controller_match(r, controller) and self._state_match(r, state) and self._search_match(r, query)}
        visible = set(direct)
        for path in list(direct):
            cur = path
            while cur and cur != '/':
                parent = self.records_by_path.get(cur, {}).get('parent_path')
                if not parent: break
                visible.add(parent); cur = parent
            visible.add('/')
        return direct, visible

    def apply_filters(self, *_args, select_path=None):
        self.tree.blockSignals(True)
        try:
            self.tree.clear(); direct, visible = self._matching_paths(); items = {}
            for record in self.records:
                path = record['path']
                if path not in visible: continue
                vals = [
                    record.get('name',''),
                    _state_label(record.get('process_state')) if record.get('processes') is None else str(record.get('processes')),
                    _state_label(record.get('thread_state')) if record.get('threads') is None else str(record.get('threads')),
                    record.get('controllers_display',''), record.get('cpu_limit',''), record.get('memory_limit',''), record.get('pids_limit',''),
                ]
                item = QTreeWidgetItem(vals); item.setData(0, Qt.ItemDataRole.UserRole, path)
                if path not in direct:
                    # Ancestor retained only for context.
                    font = item.font(0); font.setItalic(True); item.setFont(0, font)
                parent_path = record.get('parent_path')
                if parent_path and parent_path in items: items[parent_path].addChild(item)
                else: self.tree.addTopLevelItem(item)
                items[path] = item
            self.tree.expandToDepth(1)
            target = items.get(select_path) if select_path else None
            if target is None and items:
                # Prefer the first direct match; otherwise root.
                first_path = next((r['path'] for r in self.records if r['path'] in direct), next(iter(items.keys())))
                target = items.get(first_path)
            if target is not None:
                self.tree.setCurrentItem(target); target.setSelected(True); self.tree.scrollToItem(target)
        finally:
            self.tree.blockSignals(False)
        self._selection_changed(self.tree.currentItem(), None)
        filtered = len(direct); total = len(self.records)
        active_filter = bool(self.search_entry.text().strip()) or self.controller_combo.currentText() != 'All Controllers' or self.state_combo.currentText() != 'All'
        if active_filter and filtered == 0:
            summary = 'No cgroups match the current filter.'
        elif active_filter:
            summary = f'(Showing {filtered} of {total} cgroups)'
        else:
            summary = ''
        self.filter_status.setText(summary)
        if not visible:
            self.info_text.clear()
        return filtered

    def current_record(self):
        item = self.tree.currentItem() if hasattr(self, 'tree') else None
        if item is None: return None
        path = item.data(0, Qt.ItemDataRole.UserRole); return self.records_by_path.get(path)

    def _selection_changed(self, current, _previous):
        if current is None: self.info_text.clear(); return
        path = current.data(0, Qt.ItemDataRole.UserRole); record = self.records_by_path.get(path)
        if record is None: self.info_text.clear(); return
        details = self.detail_cache.get(path)
        if details is None and self.snapshot and self.snapshot.get('supported'):
            try:
                details = collect_cgroup_details(record, self.snapshot.get('mount') or {}, self.snapshot.get('mount_namespace') or '')
                self.detail_cache[path] = details
            except Exception as exc:
                details = {'error': str(exc), 'files': {}, 'membership': {}, 'context': {}, 'context_refs': []}
                self.detail_cache[path] = details
        self._render_details(record, details)

    def _render_unavailable(self, snapshot):
        self.info_text.clear(); _append_heading(self.info_text, 'Cgroup Hierarchy')
        _append_property(self.info_text, 'Status', 'Unsupported hierarchy' if snapshot.get('v1_mounts') else 'Unavailable')
        _append_property(self.info_text, 'Reason', snapshot.get('error') or 'Cgroup v2 hierarchy not available.')
        _append_property(self.info_text, 'Cgroup v1 Mounts Detected', len(snapshot.get('v1_mounts') or []))
        _append_property(self.info_text, 'Mount Namespace', snapshot.get('mount_namespace') or 'Not reported')
        _append_heading(self.info_text, 'Boundary'); _append_lines(self.info_text, ['Cgroups Inspector 0.0.8 intentionally supports cgroup v2 only and does not merge cgroup v1 controller hierarchies.'])

    def _file(self, details, name): return (details.get('files') or {}).get(name, {'state':'not-exposed','value':None,'error':''})

    def _cpu_max_parts(self, item):
        if (item or {}).get('state') != 'ok':
            state = _friendly_state(item)
            return state, state, None
        raw = str((item or {}).get('value') or '').strip()
        parts = raw.split()
        quota = parts[0] if parts else '(empty)'
        period = parts[1] if len(parts) > 1 else 'Not reported'
        nominal = None
        if quota != 'max':
            try:
                q = int(quota, 10); p = int(period, 10)
                if p > 0:
                    nominal = f'{(q / p) * 100:.1f}%'
            except (TypeError, ValueError, ZeroDivisionError):
                pass
        return quota, period, nominal

    def _cgroup_stat_value(self, details, key):
        item = self._file(details, 'cgroup.stat')
        if item.get('state') != 'ok':
            return _friendly_state(item)
        values = dict(key_values_for(item))
        return values.get(key, 'Not exposed')

    def _render_details(self, record, details):
        self.info_text.clear()
        if details.get('error'):
            _append_heading(self.info_text, 'Cgroup'); _append_property(self.info_text, 'Path', record.get('path')); _append_property(self.info_text, 'Details Error', details.get('error')); return
        f = lambda name: self._file(details, name)
        _append_heading(self.info_text, 'Cgroup')
        for label, value in [
            ('Path', record.get('path')), ('Name', record.get('name')), ('Parent', record.get('parent_path') or 'None (root)'), ('Depth', record.get('depth')),
            ('Type', _friendly_state(f('cgroup.type'))), ('Children', record.get('children_count')), ('Descendants', self._cgroup_stat_value(details, 'nr_descendants')), ('Processes', record.get('processes') if record.get('processes') is not None else _state_label(record.get('process_state'))),
            ('Threads', record.get('threads') if record.get('threads') is not None else _state_label(record.get('thread_state'))), ('Populated', record.get('populated') if record.get('populated') is not None else 'Not exposed'),
            ('Frozen', record.get('frozen') if record.get('frozen') is not None else 'Not exposed'), ('Max Depth', _friendly_state(f('cgroup.max.depth'))), ('Max Descendants', _friendly_state(f('cgroup.max.descendants'))),
        ]: _append_property(self.info_text, label, value)

        _append_heading(self.info_text, 'Controllers')
        _append_property(self.info_text, 'Available Controllers', _friendly_state(f('cgroup.controllers')))
        _append_property(self.info_text, 'Enabled for Children', _friendly_state(f('cgroup.subtree_control')))
        _append_lines(self.info_text, ['Available controllers and subtree control are distinct kernel concepts; the applet does not infer one from the other.'])

        membership = details.get('membership') or {}
        _append_heading(self.info_text, 'Membership')
        _append_property(self.info_text, 'Process Count', len(membership.get('processes') or []) if membership.get('process_state') == 'ok' else _state_label(membership.get('process_state')))
        _append_property(self.info_text, 'Thread Count', len(membership.get('threads') or []) if membership.get('thread_state') == 'ok' else _state_label(membership.get('thread_state')))
        for member in (membership.get('processes') or [])[:100]: _append_property(self.info_text, f"PID {member['pid']}", member.get('comm') or 'Not reported')
        if len(membership.get('processes') or []) > 100: _append_property(self.info_text, 'Additional Processes', len(membership['processes']) - 100)

        _append_heading(self.info_text, 'CPU')
        _append_property(self.info_text, 'Weight', _friendly_state(f('cpu.weight')))
        _append_property(self.info_text, 'Weight Nice', _friendly_state(f('cpu.weight.nice')))
        quota, period, nominal = self._cpu_max_parts(f('cpu.max'))
        _append_property(self.info_text, 'Max Quota', quota)
        _append_property(self.info_text, 'Max Period', period)
        if f('cpu.max').get('state') == 'ok':
            _append_property(self.info_text, 'Raw cpu.max', f('cpu.max').get('value'))
        if nominal is not None:
            _append_property(self.info_text, 'Equivalent Nominal Quota', nominal)
        _append_property(self.info_text, 'Burst', _friendly_state(f('cpu.max.burst')))
        _append_property(self.info_text, 'Utilization Clamp Min', _friendly_state(f('cpu.uclamp.min')))
        _append_property(self.info_text, 'Utilization Clamp Max', _friendly_state(f('cpu.uclamp.max')))
        _append_property(self.info_text, 'Idle', _friendly_state(f('cpu.idle')))
        self._append_kv_file('CPU Statistics', f('cpu.stat'))
        if f('cpu.stat.local').get('state') == 'ok': self._append_kv_file('Local CPU Statistics', f('cpu.stat.local'))
        _append_lines(self.info_text, ['CPU accounting is cumulative. Cgroups Inspector does not convert it to CPU percentages or rates.'])

        _append_heading(self.info_text, 'CPUSet')
        for label,name in [('Configured CPUs','cpuset.cpus'),('Effective CPUs','cpuset.cpus.effective'),('Configured Memory Nodes','cpuset.mems'),('Effective Memory Nodes','cpuset.mems.effective'),('Partition State','cpuset.cpus.partition'),('Exclusive CPUs','cpuset.cpus.exclusive'),('Effective Exclusive CPUs','cpuset.cpus.exclusive.effective')]: _append_property(self.info_text,label,_friendly_state(f(name)))

        _append_heading(self.info_text, 'Memory')
        for label,name,bytes_ in [
            ('Current','memory.current',True),('Minimum','memory.min',True),('Low','memory.low',True),('High','memory.high',True),('Maximum','memory.max',True),('Peak','memory.peak',True),
            ('Swap Current','memory.swap.current',True),('Swap High','memory.swap.high',True),('Swap Maximum','memory.swap.max',True),('Zswap Current','memory.zswap.current',True),('Zswap Maximum','memory.zswap.max',True),('OOM Group','memory.oom.group',False),
        ]:
            item=f(name); val = format_bytes(item.get('value')) if bytes_ and item.get('state')=='ok' else _friendly_state(item); _append_property(self.info_text,label,val)
        self._append_kv_file('Memory Events', f('memory.events')); self._append_kv_file('Local Memory Events', f('memory.events.local')); self._append_kv_file('Memory Statistics', f('memory.stat')); self._append_kv_file('Memory NUMA Statistics', f('memory.numa_stat'))

        _append_heading(self.info_text, 'I/O')
        _append_property(self.info_text, 'Maximum Rules', _friendly_state(f('io.max'))); _append_property(self.info_text, 'Weight', _friendly_state(f('io.weight'))); _append_property(self.info_text, 'Latency', _friendly_state(f('io.latency')))
        io_rows = details.get('io_stat') or []
        if io_rows:
            for row in io_rows:
                _append_property(self.info_text, f"Device {row['device']}", ' '.join(f'{k}={v}' for k,v in row['fields']))
        else: _append_property(self.info_text, 'Statistics', _friendly_state(f('io.stat')))
        _append_lines(self.info_text, ['I/O counters are cumulative; no throughput or IOPS rates are calculated.'])

        _append_heading(self.info_text, 'PIDs')
        _append_property(self.info_text, 'Current', _friendly_state(f('pids.current'))); _append_property(self.info_text, 'Maximum', _friendly_state(f('pids.max')))
        self._append_kv_file('PIDs Events', f('pids.events')); self._append_kv_file('Local PIDs Events', f('pids.events.local'))

        _append_heading(self.info_text, 'Pressure')
        for resource, filename in [('CPU','cpu.pressure'),('Memory','memory.pressure'),('I/O','io.pressure')]:
            item=f(filename)
            if item.get('state') == 'ok':
                rows = (details.get('pressure') or {}).get(filename, [])
                for row in rows: _append_property(self.info_text, f"{resource} {row['kind']}", ' '.join(f'{k}={v}' for k,v in row['values']))
            else: _append_property(self.info_text, resource, _friendly_state(item))
        _append_lines(self.info_text, ['Per-cgroup PSI is contextual here; Kernel Pressure remains the dedicated PSI inspector.'])

        _append_heading(self.info_text, 'Events & Accounting')
        self._append_kv_file('Cgroup Events', f('cgroup.events')); self._append_kv_file('Cgroup Statistics', f('cgroup.stat')); _append_property(self.info_text, 'Freeze Interface', _friendly_state(f('cgroup.freeze')))

        _append_heading(self.info_text, 'Context')
        context = details.get('context') or {}; _append_property(self.info_text, 'Systemd-like Unit', context.get('unit') or 'Not identified'); _append_property(self.info_text, 'Systemd Slice Path', ' / '.join(context.get('slices') or []) or 'Not identified')
        refs = details.get('context_refs') or []
        _append_property(self.info_text, 'Suite Context References', len(refs))
        for ref in refs[:20]: _append_property(self.info_text, 'Reference', ', '.join(f'{k}={v}' for k,v in ref.items()))
        if len(refs)>20: _append_property(self.info_text, 'Additional References', len(refs)-20)

        known_rendered = {
            'cgroup.type','cgroup.controllers','cgroup.subtree_control','cgroup.events','cgroup.stat','cgroup.freeze','cgroup.max.depth','cgroup.max.descendants',
            'cpu.weight','cpu.weight.nice','cpu.max','cpu.max.burst','cpu.stat','cpu.stat.local','cpu.uclamp.min','cpu.uclamp.max','cpu.idle',
            'cpuset.cpus','cpuset.cpus.effective','cpuset.mems','cpuset.mems.effective','cpuset.cpus.partition','cpuset.cpus.exclusive','cpuset.cpus.exclusive.effective',
            'memory.current','memory.min','memory.low','memory.high','memory.max','memory.peak','memory.swap.current','memory.swap.high','memory.swap.max','memory.zswap.current','memory.zswap.max','memory.events','memory.events.local','memory.stat','memory.numa_stat','memory.oom.group',
            'io.stat','io.max','io.weight','io.latency','pids.current','pids.max','pids.events','pids.events.local','cpu.pressure','memory.pressure','io.pressure'
        }
        extras = [(name, item) for name,item in sorted((details.get('files') or {}).items()) if name not in known_rendered]
        if extras:
            _append_heading(self.info_text, 'Additional Controller Files')
            for name,item in extras:
                _append_property(self.info_text, name, _friendly_state(item))
            _append_lines(self.info_text, ['Optional and future kernel controller files are retained here rather than silently discarded or assigned guessed semantics.'])

        _append_heading(self.info_text, 'Source')
        mount = details.get('mount') or {}
        _append_property(self.info_text, 'Cgroup v2 Mount', mount.get('mount_point') or 'Not reported')
        namespace = details.get('mount_namespace') or 'Not reported'
        _append_property(self.info_text, 'Mount Namespace', f'/proc/self/ns/mnt → {namespace}' if namespace != 'Not reported' else namespace)
        _append_property(self.info_text, 'Selected Path', record.get('path'))
        _append_property(self.info_text, 'Filesystem Path', details.get('base'))
        _append_property(self.info_text, 'Acquired', datetime.fromtimestamp(float(details.get('acquired_epoch') or 0)).isoformat(sep=' ',timespec='seconds') if details.get('acquired_epoch') else 'Not reported')
        source_files = details.get('source_files') or []
        base_path = str(details.get('base') or '')
        cgroup_sources = [src for src in source_files if base_path and str(src.get('path','')).startswith(base_path.rstrip('/') + '/')]
        proc_sources = [src for src in source_files if str(src.get('path','')).startswith('/proc/')]
        if cgroup_sources:
            _append_property(self.info_text, 'Cgroup Files Consulted', len(cgroup_sources))
            for source in cgroup_sources:
                state = source.get('state', 'read-failed')
                suffix = '' if state == 'ok' else f' [{file_state_text(source)}]'
                _append_property(self.info_text, 'Source File', f"{source.get('path','')}{suffix}")
        else:
            _append_property(self.info_text, 'Cgroup Files Consulted', 'None reported')
        if proc_sources:
            _append_property(self.info_text, 'Member Context Reads', len(proc_sources))
            _append_property(self.info_text, 'Member Context Source', '/proc/<pid-or-tid>/comm')
        _append_lines(self.info_text, ['This inspector reports the cgroup hierarchy visible to the current process. It does not claim host-global completeness in containers or restricted mount namespaces.'])
        cursor=self.info_text.textCursor(); cursor.movePosition(QTextCursor.MoveOperation.Start); self.info_text.setTextCursor(cursor); self.info_text.verticalScrollBar().setValue(0)

    def _append_kv_file(self, label, item):
        if item.get('state') != 'ok': _append_property(self.info_text, label, _friendly_state(item)); return
        pairs = key_values_for(item)
        if not pairs: _append_property(self.info_text, label, item.get('value') if item.get('value') != '' else '(empty)'); return
        _append_property(self.info_text, label, f'{len(pairs)} field(s)')
        for key,value in pairs: _append_property(self.info_text, f'  {key}', value)

    def current_context_references(self):
        record = self.current_record()
        if not record:
            return []
        details = self.detail_cache.get(record.get('path')) or {}
        return list(details.get('context_refs') or [{'type': 'cgroup', 'path': record.get('path', '')}])

    def open_context_reference(self, reference):
        """Best-effort Suite navigation hook. v0.0.8 consumes cgroup-path identity only."""
        if not isinstance(reference, dict) or reference.get('type') != 'cgroup':
            return False
        path = str(reference.get('path') or '')
        if not path or path not in self.records_by_path:
            return False
        # Navigation uses the already-acquired hierarchy and never scans implicitly.
        self.search_entry.blockSignals(True); self.search_entry.clear(); self.search_entry.blockSignals(False)
        self.controller_combo.blockSignals(True); self.controller_combo.setCurrentText('All Controllers'); self.controller_combo.blockSignals(False)
        self.state_combo.blockSignals(True); self.state_combo.setCurrentText('All'); self.state_combo.blockSignals(False)
        self.apply_filters(select_path=path)
        return bool(self.current_record() and self.current_record().get('path') == path)

    def show_options(self): CgroupsOptionsDialog(self).exec()

    def export_selected_data(self, include_hierarchy, include_details, parent=None):
        rows=[]
        if include_hierarchy:
            for r in self.records:
                rows.append({
                    'path':r.get('path',''),'parent':r.get('parent_path',''),'depth':r.get('depth',''),'process_count':r.get('processes',''),'thread_count':r.get('threads',''),
                    'controllers':' '.join(r.get('controllers') or []),'subtree_control':' '.join(r.get('subtree_control') or []),'populated':r.get('populated',''),'frozen':r.get('frozen',''),
                    'cpu_max':r.get('cpu_limit_raw',''),'memory_current':r.get('memory_current_raw',''),'memory_max':r.get('memory_limit_raw',''),'pids_current':r.get('pids_current_raw',''),'pids_max':r.get('pids_limit_raw',''),
                })
        sections={}
        if include_details:
            record=self.current_record(); details=self.detail_cache.get(record.get('path')) if record else None
            if record and details:
                sections['Selected Metadata Details'] = self.metadata_text_for_export(record, details)
            else:
                sections['Selected Metadata Details'] = 'Not acquired in this session.'
        if not include_hierarchy and not include_details:
            QMessageBox.information(parent or self,'Export','Select at least one data set to export.'); return
        path=export_records_dialog(parent or self, APPLET_NAME, rows, columns=[('path','Path'),('parent','Parent'),('depth','Depth'),('process_count','Processes'),('thread_count','Threads'),('controllers','Controllers'),('subtree_control','Subtree Control'),('populated','Populated'),('frozen','Frozen'),('cpu_max','CPU Max'),('memory_current','Memory Current'),('memory_max','Memory Max'),('pids_current','PIDs Current'),('pids_max','PIDs Max')], sections=sections)
        if path is not None: self.set_status(f'Exported Cgroups Inspector data to {path}')

    def metadata_text_for_export(self, record, details):
        original=self.info_text; temp=_metadata_canvas(self); self.info_text=temp
        try: self._render_details(record,details); return temp.toPlainText()
        finally: self.info_text=original


def create_applet(parent=None): return CgroupsInspectorTab(parent=parent)


def run_standalone():
    import sys
    from PyQt6.QtGui import QIcon
    from PyQt6.QtWidgets import QMainWindow
    app=QApplication(sys.argv); app.setApplicationName(APPLET_NAME); app.setOrganizationName(APPLET_AUTHOR); app.setStyleSheet(STANDALONE_STYLESHEET)
    icon_path=Path(__file__).resolve().parent/'icon.png'
    if icon_path.is_file(): app.setWindowIcon(QIcon(str(icon_path)))
    window=QMainWindow(); window.setWindowTitle(f'{APPLET_NAME} {APPLET_VERSION} — LinSpectacles Applet')
    if icon_path.is_file(): window.setWindowIcon(QIcon(str(icon_path)))
    window.setCentralWidget(create_applet()); window.resize(1380,820); window.show(); return app.exec()


if __name__ == "__main__":
    raise SystemExit(run_standalone())
