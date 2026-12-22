"""AI configuration dialog supporting local (Ollama / LM Studio) and optional cloud (OpenRouter / Gemini) providers."""

from __future__ import annotations

from PyQt6.QtCore import Qt
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from core.i18n import Translator
from core.local_ai import (
    CLOUD_PROVIDERS,
    AIConfig,
    ModelDiscoveryWorker,
    count_free_models,
    default_url_for_provider,
)
from ui.icons import make_icon, make_pixmap

_RECOMMENDED_BY_PROVIDER: dict[str, tuple[tuple[str, dict[str, str]], ...]] = {
    "ollama": (
        ("qwen2.5:3b", {"en": "~2.0 GB · Balanced EN/TR/ES, light", "tr": "~2.0 GB · Dengeli TR/EN/ES, hafif", "es": "~2.0 GB · Equilibrado EN/TR/ES, ligero"}),
        ("gemma3:4b", {"en": "~3.3 GB · Strong reasoning, 4–6 GB VRAM", "tr": "~3.3 GB · Güçlü akıl yürütme, 4–6 GB VRAM", "es": "~3.3 GB · Buen razonamiento, 4–6 GB VRAM"}),
        ("qwen2.5vl:3b", {"en": "~3.2 GB · Vision for BSOD photos", "tr": "~3.2 GB · BSOD fotoğrafları için görsel", "es": "~3.2 GB · Visión para fotos BSOD"}),
        ("qwen2.5:7b", {"en": "~4.7 GB · Best accuracy, 8 GB+ VRAM", "tr": "~4.7 GB · En iyi doğruluk, 8 GB+ VRAM", "es": "~4.7 GB · Mejor precisión, 8 GB+ VRAM"}),
    ),
    "lmstudio": (
        ("qwen2.5-3b-instruct", {"en": "Compact EN/TR/ES instruct model", "tr": "Kompakt TR/EN/ES instruct modeli", "es": "Modelo instruct compacto EN/TR/ES"}),
        ("gemma-3-4b-it", {"en": "Strong reasoning & vision", "tr": "Güçlü akıl yürütme ve görsel", "es": "Buen razonamiento y visión"}),
        ("llama-3.2-3b-instruct", {"en": "Fast lightweight troubleshooting", "tr": "Hızlı ve hafif sorun giderme", "es": "Solución rápida y ligera"}),
    ),
    "openrouter": (
        ("openrouter/free", {"en": "Auto free router · Text + Vision", "tr": "Otomatik ücretsiz · Metin + Görsel", "es": "Router gratis auto · Texto + Visión"}),
        ("google/gemma-4-31b-it:free", {"en": "Free · Technical + BSOD Vision", "tr": "Ücretsiz · Güçlü Teknik + BSOD Görsel", "es": "Gratis · Técnico + Visión BSOD"}),
        ("nvidia/nemotron-3-ultra-550b-a55b:free", {"en": "Free · 550B Deep Reasoning", "tr": "Ücretsiz · 550B Derin Teknik Analiz", "es": "Gratis · 550B Razonamiento profundo"}),
        ("nvidia/nemotron-3.5-super-vl:free", {"en": "Free · Technical + Vision (1M ctx)", "tr": "Ücretsiz · Teknik + Görsel (1M ctx)", "es": "Gratis · Técnico + Visión (1M ctx)"}),
        ("z-ai/glm-5.3:free", {"en": "Free · Code & System Diagnostics", "tr": "Ücretsiz · Kod ve Sistem Analizi", "es": "Gratis · Código y diagnóstico"}),
        ("prime-intellect/intellect-4:free", {"en": "Free · Deep Technical Reasoning", "tr": "Ücretsiz · Derin Teknik Akıl Yürütme", "es": "Gratis · Razonamiento técnico"}),
        ("google/gemma-4-26b-a4b-it:free", {"en": "Free · Fast MoE + Vision", "tr": "Ücretsiz · Hızlı MoE + Görsel", "es": "Gratis · MoE rápido + Visión"}),
        ("nvidia/nemotron-3.5-lightning:free", {"en": "Free · Ultra-fast Technical", "tr": "Ücretsiz · Çok Hızlı Teknik Analiz", "es": "Gratis · Técnico ultrarrápido"}),
    ),
    "gemini": (
        ("gemini-3.6-flash", {"en": "Recommended · Fast, Tech & Vision", "tr": "Önerilen · Hızlı, Teknik ve Görsel", "es": "Recomendado · Rápido, técnico y visión"}),
        ("gemini-3.5-flash-lite", {"en": "Ultra-fast · High Free Quota", "tr": "Çok Hızlı · Yüksek Ücretsiz Kota", "es": "Ultrarrápido · Alta cuota gratis"}),
        ("gemini-2.5-flash", {"en": "Balanced · Technical & Vision", "tr": "Dengeli · Teknik ve Görsel", "es": "Equilibrado · Técnico y visión"}),
        ("gemini-2.5-pro", {"en": "Deep Root-Cause & Stack Analysis", "tr": "Derin Kök Neden ve Yığın Analizi", "es": "Análisis profundo de causa raíz"}),
    ),
}


class AISettingsDialog(QDialog):
    """Modal dialog for configuring Ollama, LM Studio, OpenRouter, or Gemini API endpoints."""

    def __init__(self, config: AIConfig, translator: Translator, parent=None) -> None:
        super().__init__(parent)
        self._config = AIConfig(
            provider=config.provider,
            base_url=config.base_url,
            model=config.model,
            api_key=config.api_key,
            anonymize=config.anonymize,
        )
        self._tr = translator
        self._worker: ModelDiscoveryWorker | None = None
        self._model_chips: dict[str, QPushButton] = {}
        self._cached_keys: dict[str, str] = {
            p: (config.api_key if p == config.provider else AIConfig.load_api_key(p))
            for p in CLOUD_PROVIDERS
        }
        self._cached_urls: dict[str, str] = {
            p: (config.base_url if p == config.provider else AIConfig.load_base_url(p))
            for p in _RECOMMENDED_BY_PROVIDER
        }
        self._cached_models: dict[str, str] = {
            p: (config.model if p == config.provider else AIConfig.load_model(p))
            for p in _RECOMMENDED_BY_PROVIDER
        }
        self._active_provider: str = config.provider

        self.setMinimumWidth(720)
        self.setModal(True)
        self._build_ui()
        self._load_values()
        self._apply_provider_ui(self._config.provider, preserve_current=False)
        self._sync_chip_states()

    def _is_light(self) -> bool:
        try:
            return self.palette().window().color().lightness() > 128
        except Exception:
            return False

    def _build_ui(self) -> None:
        is_light = self._is_light()
        primary_col = "#4f46e5" if is_light else "#818cf8"
        muted_col = "#475569" if is_light else "#94a3b8"
        shield_col = "#15803d" if is_light else "#34d399"
        warn_bg = "#fef3c7" if is_light else "rgba(245, 158, 11, 0.14)"
        warn_fg = "#92400e" if is_light else "#fde68a"
        warn_bd = "#d97706"

        root = QVBoxLayout(self)
        root.setSpacing(13)
        root.setContentsMargins(20, 18, 20, 18)

        self.setWindowTitle(self._tr.t("ai.dialog_title"))

        # Header
        header_row = QHBoxLayout()
        header_row.setSpacing(12)

        icon_box = QFrame()
        icon_box.setFixedSize(40, 40)
        icon_box.setObjectName("inspectorCard")
        icon_layout = QHBoxLayout(icon_box)
        icon_layout.setContentsMargins(0, 0, 0, 0)
        self.header_icon_lbl = QLabel()
        self.header_icon_lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.header_icon_lbl.setPixmap(make_pixmap("ai", primary_col, 20))
        icon_layout.addWidget(self.header_icon_lbl)
        header_row.addWidget(icon_box, 0, Qt.AlignmentFlag.AlignTop)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title = QLabel(self._tr.t("ai.dialog_title"))
        title.setObjectName("brandTitle")
        self.sub_lbl = QLabel(self._tr.t("ai.dialog_subtitle"))
        self.sub_lbl.setObjectName("mutedLabel")
        self.sub_lbl.setWordWrap(True)
        title_col.addWidget(title)
        title_col.addWidget(self.sub_lbl)
        header_row.addLayout(title_col, 1)
        root.addLayout(header_row)

        # Settings card
        settings_card = QFrame()
        settings_card.setProperty("card", True)
        card_layout = QVBoxLayout(settings_card)
        card_layout.setSpacing(10)
        card_layout.setContentsMargins(16, 14, 16, 14)

        form = QFormLayout()
        form.setSpacing(10)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.ExpandingFieldsGrow)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)

        self.provider_combo = QComboBox()
        self.provider_combo.addItem(self._tr.t("ai.provider_ollama"), "ollama")
        self.provider_combo.addItem(self._tr.t("ai.provider_lmstudio"), "lmstudio")
        self.provider_combo.addItem(self._tr.t("ai.provider_openrouter"), "openrouter")
        self.provider_combo.addItem(self._tr.t("ai.provider_gemini"), "gemini")
        self.provider_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.provider_combo.currentIndexChanged.connect(self._on_provider_changed)
        form.addRow(self._tr.t("ai.provider"), self.provider_combo)

        self.url_edit = QLineEdit()
        self.url_edit.setPlaceholderText(default_url_for_provider("ollama"))
        form.addRow(self._tr.t("ai.base_url"), self.url_edit)

        self.api_key_label = QLabel(self._tr.t("ai.api_key"))
        api_key_row = QWidget()
        akr = QHBoxLayout(api_key_row)
        akr.setContentsMargins(0, 0, 0, 0)
        akr.setSpacing(6)
        self.api_key_edit = QLineEdit()
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.api_key_edit.setPlaceholderText(self._tr.t("ai.api_key_placeholder"))
        self.api_key_edit.textChanged.connect(self._update_key_saved_badge)
        self.api_key_edit.returnPressed.connect(self._on_test_models)
        self.key_saved_lbl = QLabel()
        self.key_saved_lbl.setVisible(False)
        self.show_key_btn = QPushButton(self._tr.t("ai.show_key"))
        self.show_key_btn.setCheckable(True)
        self.show_key_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.show_key_btn.toggled.connect(self._on_toggle_key_visibility)
        self.clear_key_btn = QPushButton(self._tr.t("ai.clear_key"))
        self.clear_key_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_key_btn.clicked.connect(self._on_clear_key)
        akr.addWidget(self.api_key_edit, 1)
        akr.addWidget(self.key_saved_lbl, 0)
        akr.addWidget(self.show_key_btn, 0)
        akr.addWidget(self.clear_key_btn, 0)
        self.api_key_row_widget = api_key_row
        form.addRow(self.api_key_label, self.api_key_row_widget)

        model_row = QHBoxLayout()
        model_row.setSpacing(8)
        self.model_combo = QComboBox()
        self.model_combo.setEditable(True)
        self.model_combo.setMinimumWidth(200)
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

        # Cloud privacy notice banner
        self.cloud_notice = QFrame()
        self.cloud_notice.setStyleSheet(
            f"background-color: {warn_bg}; border-left: 3px solid {warn_bd}; border-radius: 5px;"
        )
        cn_lay = QHBoxLayout(self.cloud_notice)
        cn_lay.setContentsMargins(10, 8, 10, 8)
        cn_lay.setSpacing(8)
        cn_icon = QLabel()
        cn_icon.setPixmap(make_pixmap("cloud", warn_bd, 16))
        cn_lbl = QLabel(self._tr.t("ai.cloud_notice"))
        cn_lbl.setWordWrap(True)
        cn_lbl.setStyleSheet(f"color: {warn_fg}; font-size: 12px; background: transparent; border: none;")
        cn_lay.addWidget(cn_icon, 0, Qt.AlignmentFlag.AlignTop)
        cn_lay.addWidget(cn_lbl, 1)
        self.cloud_notice.setVisible(False)
        card_layout.addWidget(self.cloud_notice)

        self.status_lbl = QLabel("")
        self.status_lbl.setWordWrap(True)
        self.status_lbl.setObjectName("mutedLabel")
        card_layout.addWidget(self.status_lbl)

        root.addWidget(settings_card)

        # Dynamic recommended models card (2-column grid so long OpenRouter IDs never clip)
        rec_card = QFrame()
        rec_card.setObjectName("inspectorCard")
        rec_layout = QVBoxLayout(rec_card)
        rec_layout.setSpacing(8)
        rec_layout.setContentsMargins(14, 12, 14, 12)

        self.rec_title_lbl = QLabel()
        self.rec_title_lbl.setObjectName("sectionTitle")
        rec_layout.addWidget(self.rec_title_lbl)

        self.rec_hint_lbl = QLabel()
        self.rec_hint_lbl.setObjectName("mutedLabel")
        self.rec_hint_lbl.setWordWrap(True)
        rec_layout.addWidget(self.rec_hint_lbl)

        self.chips_container = QWidget()
        self.chips_grid = QGridLayout(self.chips_container)
        self.chips_grid.setContentsMargins(0, 0, 0, 0)
        self.chips_grid.setHorizontalSpacing(8)
        self.chips_grid.setVerticalSpacing(7)
        self.chips_grid.setColumnStretch(0, 1)
        self.chips_grid.setColumnStretch(1, 1)
        rec_layout.addWidget(self.chips_container)

        root.addWidget(rec_card)

        # Language sync hint + Privacy anonymization toggle
        lang_hint = QLabel(self._tr.t("ai.lang_sync_hint"))
        lang_hint.setObjectName("mutedLabel")
        lang_hint.setWordWrap(True)
        root.addWidget(lang_hint)

        anon_row = QHBoxLayout()
        anon_row.setSpacing(8)
        shield_lbl = QLabel()
        shield_lbl.setPixmap(make_pixmap("shield", shield_col, 15))
        self.anon_check = QCheckBox(self._tr.t("ai.anonymize_check"))
        anon_row.addWidget(shield_lbl)
        anon_row.addWidget(self.anon_check, 1)
        root.addLayout(anon_row)

        # Footer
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

    def _on_toggle_key_visibility(self, checked: bool) -> None:
        self.api_key_edit.setEchoMode(QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password)
        self.show_key_btn.setText(self._tr.t("ai.hide_key" if checked else "ai.show_key"))

    def _on_clear_key(self) -> None:
        self.api_key_edit.clear()
        if self._active_provider in CLOUD_PROVIDERS:
            self._cached_keys[self._active_provider] = ""
        self._update_key_saved_badge()

    def _update_key_saved_badge(self) -> None:
        has_key = bool(self.api_key_edit.text().strip())
        is_cloud = self._active_provider in CLOUD_PROVIDERS
        if is_cloud and has_key:
            col = "#15803d" if self._is_light() else "#34d399"
            self.key_saved_lbl.setText(self._tr.t("ai.key_saved_badge"))
            self.key_saved_lbl.setStyleSheet(
                f"color: {col}; font-size: 11px; font-weight: 700; padding: 0 4px;"
            )
            self.key_saved_lbl.setVisible(True)
        else:
            self.key_saved_lbl.setVisible(False)
        self.clear_key_btn.setEnabled(has_key)

    def _populate_model_combo(self, provider: str, preferred_model: str) -> None:
        curated = [m for m, _ in _RECOMMENDED_BY_PROVIDER.get(provider, ())]
        items: list[str] = []
        if preferred_model and preferred_model not in curated:
            items.append(preferred_model)
        items.extend(curated)

        self.model_combo.blockSignals(True)
        self.model_combo.clear()
        self.model_combo.addItems(items)
        target = preferred_model or (curated[0] if curated else "")
        if target:
            self.model_combo.setCurrentText(target)
        self.model_combo.blockSignals(False)

    def _rebuild_chips(self, provider: str) -> None:
        lang = self._tr.language if self._tr.language in ("en", "tr", "es") else "en"
        while self.chips_grid.count():
            item = self.chips_grid.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()
        self._model_chips.clear()

        titles_map = {
            "ollama": {
                "en": "Recommended Lightweight Ollama Models",
                "tr": "Önerilen Hafif Ollama Modelleri",
                "es": "Modelos ligeros de Ollama recomendados",
            },
            "lmstudio": {
                "en": "Recommended LM Studio Models",
                "tr": "Önerilen LM Studio Modelleri",
                "es": "Modelos de LM Studio recomendados",
            },
            "openrouter": {
                "en": "Recommended & Usable OpenRouter Models",
                "tr": "Önerilen ve Kullanılabilir OpenRouter Modelleri",
                "es": "Modelos recomendados y gratuitos de OpenRouter",
            },
            "gemini": {
                "en": "Recommended & Usable Gemini API Models",
                "tr": "Önerilen ve Kullanılabilir Gemini API Modelleri",
                "es": "Modelos recomendados de Gemini API",
            },
        }
        hints_map = {
            "ollama": {
                "en": "Click a chip to fill the model name (install with: ollama pull <model>).",
                "tr": "Bir modele tıklayarak adı doldurun (indirme: ollama pull <model>).",
                "es": "Haz clic en un modelo para rellenar su nombre (instala con: ollama pull <model>).",
            },
            "lmstudio": {
                "en": "Click a chip to fill the model name, or load models from your local LM Studio server.",
                "tr": "Sunucuda yüklü bir model seçin veya adına tıklayıp 'Doğrula' düğmesine basın.",
                "es": "Haz clic para rellenar el nombre o carga modelos desde tu servidor LM Studio local.",
            },
            "openrouter": {
                "en": "Models ending in ':free' offer free-tier quota. Your API key is saved per provider.",
                "tr": "':free' uzantılı modeller ücretsiz kota sunar. Kendi API anahtarınız sağlayıcıya özel kaydedilir.",
                "es": "Los modelos ':free' ofrecen cuota gratuita. Tu clave API se guarda por proveedor.",
            },
            "gemini": {
                "en": "These models support both text and BSOD photo (Vision) analysis. Your API key is saved per provider.",
                "tr": "Bu modeller hem metin hem BSOD fotoğraf (Vision) analizini destekler. API anahtarınız kaydedilir.",
                "es": "Estos modelos admiten texto y análisis visual de fotos BSOD. Tu clave API se guarda.",
            },
        }
        self.rec_title_lbl.setText(titles_map[provider][lang])
        self.rec_hint_lbl.setText(hints_map[provider][lang])

        for idx, (model_name, desc_map) in enumerate(_RECOMMENDED_BY_PROVIDER.get(provider, ())):
            desc = desc_map.get(lang, desc_map["en"])
            chip = QPushButton(f"{model_name}\n{desc}".replace("&", "&&"))
            chip.setProperty("variant", "chip")
            chip.setCheckable(True)
            chip.setCursor(Qt.CursorShape.PointingHandCursor)
            chip.setToolTip(f"{model_name} — {desc}")
            chip.setStyleSheet("text-align: left; padding: 6px 10px;")
            chip.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
            chip.clicked.connect(lambda _checked=False, name=model_name: self._select_recommended(name))
            self._model_chips[model_name] = chip
            self.chips_grid.addWidget(chip, idx // 2, idx % 2)
        self._sync_chip_states()

    def _select_recommended(self, model_name: str) -> None:
        self.model_combo.setCurrentText(model_name)
        self._cached_models[self._active_provider] = model_name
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
        if self._config.provider in CLOUD_PROVIDERS:
            self.api_key_edit.setText(self._config.api_key)
        self._populate_model_combo(self._config.provider, self._config.model)
        self.anon_check.setChecked(self._config.anonymize)

    def _stash_active_provider(self) -> None:
        cur = self._active_provider
        self._cached_urls[cur] = self.url_edit.text().strip() or default_url_for_provider(cur)
        self._cached_models[cur] = self.model_combo.currentText().strip()
        if cur in CLOUD_PROVIDERS:
            self._cached_keys[cur] = self.api_key_edit.text().strip()

    def _apply_provider_ui(self, provider: str, preserve_current: bool = True) -> None:
        if preserve_current:
            self._stash_active_provider()

        self._active_provider = provider
        is_cloud = provider in CLOUD_PROVIDERS
        is_light = self._is_light()
        primary_col = "#4f46e5" if is_light else "#818cf8"
        cloud_col = "#0284c7" if is_light else "#38bdf8"

        self.header_icon_lbl.setPixmap(make_pixmap("cloud" if is_cloud else "ai", cloud_col if is_cloud else primary_col, 20))
        self.sub_lbl.setText(self._tr.t("ai.dialog_subtitle_cloud" if is_cloud else "ai.dialog_subtitle"))
        self.api_key_label.setVisible(is_cloud)
        self.api_key_row_widget.setVisible(is_cloud)
        self.cloud_notice.setVisible(is_cloud)
        self.url_edit.setPlaceholderText(default_url_for_provider(provider))
        self.url_edit.setText(self._cached_urls.get(provider) or default_url_for_provider(provider))
        if is_cloud:
            self.api_key_edit.setText(self._cached_keys.get(provider, ""))
            if preserve_current:
                self.anon_check.setChecked(True)
        self._update_key_saved_badge()
        self._populate_model_combo(provider, self._cached_models.get(provider, ""))
        self._rebuild_chips(provider)

    def _on_provider_changed(self) -> None:
        provider = str(self.provider_combo.currentData())
        self._apply_provider_ui(provider, preserve_current=True)
        self.status_lbl.setStyleSheet("")
        self.status_lbl.setText("")

    def _on_test_models(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        provider = str(self.provider_combo.currentData())
        url = self.url_edit.text().strip()
        api_key = self.api_key_edit.text().strip() if provider in CLOUD_PROVIDERS else ""
        self.test_btn.setEnabled(False)
        self.status_lbl.setStyleSheet("")
        self.status_lbl.setText(self._tr.t("ai.testing_cloud" if provider in CLOUD_PROVIDERS else "ai.testing"))

        self._worker = ModelDiscoveryWorker(provider, url, api_key=api_key, parent=self)
        self._worker.finished_discovery.connect(self._on_discovery_done)
        self._worker.start()

    def _on_discovery_done(self, ok: bool, models: list[str], error: str) -> None:
        self.test_btn.setEnabled(True)
        is_light = self._is_light()
        ok_col = "#15803d" if is_light else "#34d399"
        err_col = "#dc2626" if is_light else "#f87171"

        if not ok:
            self.status_lbl.setStyleSheet(f"color: {err_col}; font-weight: 600;")
            self.status_lbl.setText(f"✗ {self._tr.t('ai.connect_failed', error=error)}")
            return
        if not models:
            self.status_lbl.setStyleSheet(f"color: {err_col}; font-weight: 600;")
            self.status_lbl.setText(self._tr.t("ai.no_models"))
            return
        current = self.model_combo.currentText().strip()
        if self._active_provider == "openrouter":
            merged = list(models)
            if "openrouter/free" not in merged:
                merged.insert(0, "openrouter/free")
        else:
            curated = [m for m, _ in _RECOMMENDED_BY_PROVIDER.get(self._active_provider, ())]
            merged = []
            for m in models + curated:
                if m and m not in merged:
                    merged.append(m)
        self.model_combo.blockSignals(True)
        self.model_combo.clear()
        self.model_combo.addItems(merged)
        if current and current in merged:
            self.model_combo.setCurrentText(current)
        else:
            self.model_combo.setCurrentIndex(0)
        self.model_combo.blockSignals(False)
        self._cached_models[self._active_provider] = self.model_combo.currentText().strip()
        self._sync_chip_states()
        self.status_lbl.setStyleSheet(f"color: {ok_col}; font-weight: 600;")
        if self._active_provider == "openrouter":
            free_cnt = count_free_models(models)
            self.status_lbl.setText(f"✓ {self._tr.t('ai.connected_verified_free', count=len(models), free=free_cnt)}")
        else:
            self.status_lbl.setText(f"✓ {self._tr.t('ai.connected_verified', count=len(models))}")

    def _on_save(self) -> None:
        self._stash_active_provider()
        provider = str(self.provider_combo.currentData())

        # Persist settings and API keys for ALL providers so edited keys/models survive switching
        for p in _RECOMMENDED_BY_PROVIDER:
            AIConfig.save_provider_settings(
                provider=p,
                base_url=self._cached_urls.get(p, ""),
                model=self._cached_models.get(p, ""),
                api_key=self._cached_keys.get(p, ""),
            )

        self._config.provider = provider
        self._config.base_url = self._cached_urls.get(provider) or default_url_for_provider(provider)
        self._config.model = self._cached_models.get(provider, "")
        self._config.api_key = self._cached_keys.get(provider, "") if provider in CLOUD_PROVIDERS else ""
        self._config.anonymize = self.anon_check.isChecked()
        self._config.save()
        self.accept()

    def get_config(self) -> AIConfig:
        return self._config

    def closeEvent(self, event) -> None:  # noqa: N802
        if self._worker and self._worker.isRunning():
            self._worker.wait(1500)
        super().closeEvent(event)
