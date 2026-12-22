"""Local AI configuration dialog supporting Ollama and LM Studio."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
)

from core.i18n import Translator
from core.local_ai import (
    DEFAULT_LMSTUDIO_URL,
    DEFAULT_OLLAMA_URL,
    AIConfig,
    ModelDiscoveryWorker,
)
from ui.icons import make_icon, make_pixmap

_RECOMMENDED_MODELS: tuple[tuple[str, str, str], ...] = (
    ("qwen2.5:3b", "~2.0 GB · Balanced EN/TR, ultra-light", "~2.0 GB · Dengeli TR/EN, çok hafif"),
    ("gemma3:4b", "~3.3 GB · Strong reasoning, 4–6 GB VRAM", "~3.3 GB · Güçlü akıl yürütme, 4–6 GB VRAM"),
    ("phi4-mini", "~2.5 GB · Fast structured troubleshooting", "~2.5 GB · Hızlı yapılandırılmış sorun giderme"),
    ("qwen2.5:7b", "~4.7 GB · Best accuracy, 8 GB+ VRAM / 16 GB RAM", "~4.7 GB · En iyi doğruluk, 8 GB+ VRAM / 16 GB RAM"),
)


class AISettingsDialog(QDialog):
    """Modal dialog for configuring local-only Ollama or LM Studio endpoints."""

    def __init__(self, config: AIConfig, translator: Translator, parent=None) -> None:
        super().__init__(parent)
        self._config = AIConfig(
            provider=config.provider,
            base_url=config.base_url,
            model=config.model,
            anonymize=config.anonymize,
        )
        self._tr = translator
        self._worker: ModelDiscoveryWorker | None = None
        self._model_chips: dict[str, QPushButton] = {}

        self.setMinimumWidth(640)
        self.setModal(True)
        self._build_ui()
        self._load_values()
        self._sync_chip_states()

    def _is_light(self) -> bool:
        try:
            return self.palette().window().color().lightness() > 128
        except Exception:
            return False

    def _build_ui(self) -> None:
        is_tr = self._tr.language == "tr"
        is_light = self._is_light()
        primary_col = "#4f46e5" if is_light else "#818cf8"
        muted_col = "#475569" if is_light else "#94a3b8"
        shield_col = "#15803d" if is_light else "#34d399"

        root = QVBoxLayout(self)
        root.setSpacing(14)
        root.setContentsMargins(20, 18, 20, 18)

        self.setWindowTitle(self._tr.t("ai.dialog_title"))

        # Header with crisp vector AI icon
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        icon_box = QFrame()
        icon_box.setFixedSize(40, 40)
        icon_box.setObjectName("inspectorCard")
        icon_layout = QHBoxLayout(icon_box)
        icon_layout.setContentsMargins(0, 0, 0, 0)
        icon_lbl = QLabel()
        icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        icon_lbl.setPixmap(make_pixmap("ai", primary_col, 20))
        icon_layout.addWidget(icon_lbl)
        header_row.addWidget(icon_box, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel(self._tr.t("ai.dialog_title"))
        title.setObjectName("brandTitle")
        sub = QLabel(self._tr.t("ai.dialog_subtitle"))
        sub.setObjectName("mutedLabel")
        sub.setWordWrap(True)
        title_col.addWidget(title)
        title_col.addWidget(sub)
        header_row.addLayout(title_col, 1)
        root.addLayout(header_row)

        # Endpoint & model settings card
        settings_card = QFrame()
        settings_card.setProperty("card", True)
        card_layout = QVBoxLayout(settings_card)
        card_layout.setSpacing(12)
        card_layout.setContentsMargins(16, 14, 16, 14)

        form = QFormLayout()
        form.setSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.provider_combo = QComboBox()
        self.provider_combo.addItem("Ollama (localhost:11434)", "ollama")
        self.provider_combo.addItem("LM Studio (localhost:1234/v1)", "lmstudio")
        self.provider_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.provider_combo.currentIndexChanged.connect(self._on_provider_changed)
        form.addRow(self._tr.t("ai.provider"), self.provider_combo)

        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText(DEFAULT_OLLAMA_URL)
        form.addRow(self._tr.t("ai.base_url"), self.url_edit)

        model_row = QHBoxLayout()
        model_row.setSpacing(8)
        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.setMinimumWidth(160)
        self.model_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.model_combo.currentTextChanged.connect(lambda _: self._sync_chip_states())
        self.test_btn = QPushButton(self._tr.t("ai.test_btn").replace("&", "&&"))
        self.test_btn.setIcon(make_icon("scan", muted_col, 14))
        self.test_btn.setSizePolicy(QSizePolicy.Policy.Minimum, QSizePolicy.Policy.Fixed)
        self.test_btn.clicked.connect(self._on_test_models)
        model_row.addWidget(self.model_combo, 1)
        model_row.addWidget(self.test_btn, 0)
        form.addRow(self._tr.t("ai.model"), model_row)

        card_layout.addLayout(form)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setObjectName("mutedLabel")
        card_layout.addWidget(self.status_lbl)

        root.addWidget(settings_card)

        # Compact recommended lightweight Ollama models card
        rec_card = QFrame()
        rec_card.setObjectName("inspectorCard")
        rec_layout = QVBoxLayout(rec_card)
        rec_layout.setSpacing(8)
        rec_layout.setContentsMargins(14, 12, 14, 12)

        rec_header = QHBoxLayout()
        rec_header.setSpacing(6)
        rec_title = QLabel(
            "Önerilen Hafif Ollama Modelleri" if is_tr else "Recommended Lightweight Ollama Models"
        )
        rec_title.setObjectName("sectionTitle")
        rec_header.addWidget(rec_title)
        rec_header.addStretch(1)
        rec_layout.addLayout(rec_header)

        rec_hint = QLabel(
            "Bir modele tıklayarak adı doldurun (indirme: ollama pull <model>)."
            if is_tr
            else "Click a chip to fill the model name (install with: ollama pull <model>)."
        )
        rec_hint.setObjectName("mutedLabel")
        rec_hint.setWordWrap(True)
        rec_layout.addWidget(rec_hint)

        chips_row = QHBoxLayout()
        chips_row.setSpacing(8)
        for model_name, tip_en, tip_tr in _RECOMMENDED_MODELS:
            chip = QPushButton(model_name)
            chip.setProperty("variant", "chip")
            chip.setCheckable(True)
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setToolTip(tip_tr if is_tr else tip_en)
            chip.clicked.connect(lambda _checked=False, name=model_name: self._select_recommended(name))
            self._model_chips[model_name] = chip
            chips_row.addWidget(chip)
        chips_row.addStretch(1)
        rec_layout.addLayout(chips_row)

        root.addWidget(rec_card)

        # Privacy anonymization toggle
        anon_row = QHBoxLayout()
        anon_row.setSpacing(8)
        shield_lbl = QLabel()
        shield_lbl.setPixmap(make_pixmap("shield", shield_col, 15))
        self.anon_check = QCheckBox(self._tr.t("ai.anonymize_check"))
        anon_row.addWidget(shield_lbl)
        anon_row.addWidget(self.anon_check, 1)
        root.addLayout(anon_row)

        # Action footer
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        btn_row.addStretch(1)
        cancel_btn = QPushButton(self._tr.t("ai.cancel"))
        cancel_btn.setProperty("variant", "secondary")
        cancel_btn.clicked.connect(self.reject)
        save_btn = QPushButton(self._tr.t("ai.save"))
        save_btn.setProperty("variant", "primary")
        save_btn.setIcon(make_icon("check", "#ffffff", 14))
        save_btn.clicked.connect(self._on_save)
        btn_row.addWidget(cancel_btn)
        btn_row.addWidget(save_btn)
        root.addLayout(btn_row)

    def _select_recommended(self, model_name: str) -> None:
        self.model_combo.setCurrentText(model_name)
        self._sync_chip_states()

    def _sync_chip_states(self) -> None:
        current = self.model_combo.currentText().strip()
        for name, chip in self._model_chips.items():
            chip.blockSignals(True)
            chip.setChecked(name == current)
            chip.blockSignals(False)

    def _load_values(self) -> None:
        idx = self.provider_combo.findData(self._config.provider)
        self.provider_combo.blockSignals(True)
        self.provider_combo.setCurrentIndex(max(0, idx))
        self.provider_combo.blockSignals(False)
        self.url_edit.setText(self._config.base_url)
        if self._config.model:
            self.model_combo.addItem(self._config.model)
            self.model_combo.setCurrentText(self._config.model)
        self.anon_check.setChecked(self._config.anonymize)

    def _on_provider_changed(self) -> None:
        provider = self.provider_combo.currentData()
        cur_url = self.url_edit.text().strip()
        if not cur_url or cur_url in (DEFAULT_OLLAMA_URL, DEFAULT_LMSTUDIO_URL):
            self.url_edit.setText(DEFAULT_OLLAMA_URL if provider == "ollama" else DEFAULT_LMSTUDIO_URL)
        self.status_lbl.setText("")

    def _on_test_models(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        provider = str(self.provider_combo.currentData())
        url = self.url_edit.text().strip()
        self.test_btn.setEnabled(False)
        self.status_lbl.setText(self._tr.t("ai.testing"))

        self._worker = ModelDiscoveryWorker(provider, url, self)
        self._worker.finished_discovery.connect(self._on_discovery_done)
        self._worker.start()

    def _on_discovery_done(self, ok: bool, models: list[str], error: str) -> None:
        self.test_btn.setEnabled(True)
        if not ok:
            self.status_lbl.setText(self._tr.t("ai.connect_failed", error=error))
            return
        if not models:
            self.status_lbl.setText(self._tr.t("ai.no_models"))
            return
        current = self.model_combo.currentText().strip()
        self.model_combo.clear()
        self.model_combo.addItems(models)
        if current and current in models:
            self.model_combo.setCurrentText(current)
        else:
            self.model_combo.setCurrentIndex(0)
        self._sync_chip_states()
        self.status_lbl.setText(self._tr.t("ai.connected", count=len(models)))

    def _on_save(self) -> None:
        self._config.provider = str(self.provider_combo.currentData())
        self._config.base_url = self.url_edit.text().strip().rstrip("/")
        self._config.model = self.model_combo.currentText().strip()
        self._config.anonymize = self.anon_check.isChecked()
        self._config.save()
        self.accept()

    def get_config(self) -> AIConfig:
        return self._config

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._worker and self._worker.isRunning():
            self._worker.wait(1500)
        super().closeEvent(event)
