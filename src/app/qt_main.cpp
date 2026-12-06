#include "quickpay/chain/block.hpp"
#include "quickpay/chain/transaction.hpp"
#include "quickpay/core/address.hpp"
#include "quickpay/core/decimal.hpp"
#include "quickpay/core/json_canonical.hpp"
#include "quickpay/core/network.hpp"
#include "quickpay/core/qr_code.hpp"
#include "quickpay/crypto/crypto.hpp"
#include "quickpay/node/node.hpp"
#include "quickpay/rpc/rpc_server.hpp"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QCloseEvent>
#include <QComboBox>
#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFont>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QImage>
#include <QInputDialog>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMenu>
#include <QMenuBar>
#include <QMessageBox>
#include <QMetaObject>
#include <QPainter>
#include <QPixmap>
#include <QPlainTextEdit>
#include <QProgressBar>
#include <QPushButton>
#include <QSettings>
#include <QSpinBox>
#include <QSplashScreen>
#include <QSplitter>
#include <QStandardPaths>
#include <QStatusBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <atomic>
#include <filesystem>
#include <fstream>
#include <memory>
#include <random>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

namespace fs = std::filesystem;
using namespace quickpay;

struct GuiWalletEntry {
    std::string label;
    std::string address;
    std::string pubkey_hex;
    std::string privkey_hex;
};

static std::vector<uint8_t> gui_derive_pubkey(const std::vector<uint8_t>& priv) {
    return derive_ed25519_public_key(priv);
}

static bool gui_verify_priv_matches_pub(const std::vector<uint8_t>& priv, const std::string& pub_hex) {
    if (priv.size() != 32) return false;
    if (is_pq_pubkey_hex(pub_hex)) {
        return bytes_to_hex(derive_pq_public_key(priv)) == pub_hex;
    }
    return bytes_to_hex(derive_ed25519_public_key(priv)) == pub_hex;
}

static std::vector<uint8_t> gui_random_bytes(size_t count) {
    std::random_device rd;
    std::vector<uint8_t> out(count);
    for (size_t i = 0; i < count; ++i) {
        out[i] = static_cast<uint8_t>(rd() & 0xFF);
    }
    return out;
}

static std::vector<uint8_t> gui_random_privkey() {
    return gui_random_bytes(32);
}

struct GuiDerivedKeys {
    std::array<uint8_t, 32> enc_key{};
    std::array<uint8_t, 32> mac_key{};
};

static GuiDerivedKeys gui_derive_wallet_keys(const std::string& passphrase, const std::vector<uint8_t>& salt) {
    std::vector<uint8_t> buf;
    buf.reserve(64 + salt.size() + passphrase.size());
    buf.insert(buf.end(), salt.begin(), salt.end());
    buf.insert(buf.end(), passphrase.begin(), passphrase.end());
    Digest64 st = sha3_512(buf);
    for (int round = 0; round < 100000; ++round) {
        buf.clear();
        buf.insert(buf.end(), st.begin(), st.end());
        buf.insert(buf.end(), salt.begin(), salt.end());
        buf.insert(buf.end(), passphrase.begin(), passphrase.end());
        st = sha3_512(buf);
    }
    GuiDerivedKeys dk;
    std::copy_n(st.begin(), 32, dk.enc_key.begin());
    std::copy_n(st.begin() + 32, 32, dk.mac_key.begin());
    return dk;
}

static std::vector<uint8_t> gui_xor_stream_crypt(const std::array<uint8_t, 32>& enc_key,
                                                 const std::vector<uint8_t>& nonce,
                                                 const std::vector<uint8_t>& input) {
    std::vector<uint8_t> out(input.size());
    uint32_t counter = 0;
    size_t offset = 0;
    std::vector<uint8_t> block_in;
    block_in.reserve(32 + nonce.size() + 4);
    while (offset < input.size()) {
        block_in.clear();
        block_in.insert(block_in.end(), enc_key.begin(), enc_key.end());
        block_in.insert(block_in.end(), nonce.begin(), nonce.end());
        block_in.push_back(static_cast<uint8_t>((counter >> 24) & 0xFF));
        block_in.push_back(static_cast<uint8_t>((counter >> 16) & 0xFF));
        block_in.push_back(static_cast<uint8_t>((counter >> 8) & 0xFF));
        block_in.push_back(static_cast<uint8_t>(counter & 0xFF));
        Digest32 ks = sha3_256(block_in);
        size_t chunk = std::min<size_t>(32, input.size() - offset);
        for (size_t i = 0; i < chunk; ++i) {
            out[offset + i] = input[offset + i] ^ ks[i];
        }
        offset += chunk;
        ++counter;
    }
    return out;
}

static Digest32 gui_compute_mac(const std::array<uint8_t, 32>& mac_key,
                                const std::vector<uint8_t>& nonce,
                                const std::vector<uint8_t>& ciphertext) {
    std::vector<uint8_t> buf;
    buf.reserve(32 + nonce.size() + ciphertext.size());
    buf.insert(buf.end(), mac_key.begin(), mac_key.end());
    buf.insert(buf.end(), nonce.begin(), nonce.end());
    buf.insert(buf.end(), ciphertext.begin(), ciphertext.end());
    return sha3_256(buf);
}

static std::string gui_read_wallet_raw(const std::string& path) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) throw std::runtime_error("Cannot open wallet file: " + path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();
    const std::string magic = "QPWALLET1\n";
    if (content.rfind(magic, 0) == 0) {
        content = content.substr(magic.size());
    }
    return content;
}

static bool gui_is_wallet_encrypted(const std::string& path) {
    if (path.empty() || !fs::exists(path)) return false;
    try {
        std::string content = gui_read_wallet_raw(path);
        if (content.empty()) return false;
        JsonValue root = JsonValue::parse(content);
        const auto& obj = root.as_object();
        return obj.count("encrypted") && obj.at("encrypted").is_bool() && obj.at("encrypted").as_bool();
    } catch (...) {
        return false;
    }
}

static std::vector<GuiWalletEntry> gui_load_wallet_public(const std::string& path) {
    std::vector<GuiWalletEntry> entries;
    if (!fs::exists(path)) return entries;
    std::string content = gui_read_wallet_raw(path);
    if (content.empty()) return entries;
    JsonValue root = JsonValue::parse(content);
    const auto& obj = root.as_object();
    if (obj.count("addresses") && obj.at("addresses").is_array()) {
        for (const auto& item : obj.at("addresses").as_array()) {
            const auto& o = item.as_object();
            entries.push_back({
                o.at("label").as_string(),
                o.at("address").as_string(),
                o.at("pubkey").as_string(),
                ""
            });
        }
    }
    return entries;
}

static std::vector<GuiWalletEntry> gui_decrypt_wallet(const std::string& path,
                                                        const std::string& passphrase,
                                                        std::string* out_verifier_hex = nullptr,
                                                        std::string* out_salt_hex = nullptr) {
    std::string content = gui_read_wallet_raw(path);
    JsonValue root = JsonValue::parse(content);
    const auto& obj = root.as_object();
    std::vector<uint8_t> salt = hex_to_bytes(obj.at("salt").as_string());
    std::vector<uint8_t> nonce = hex_to_bytes(obj.at("nonce").as_string());
    std::vector<uint8_t> ct = hex_to_bytes(obj.at("ciphertext").as_string());
    std::vector<uint8_t> expected_mac = hex_to_bytes(obj.at("mac").as_string());
    GuiDerivedKeys dk = gui_derive_wallet_keys(passphrase, salt);
    Digest32 actual_mac = gui_compute_mac(dk.mac_key, nonce, ct);
    uint8_t diff = (expected_mac.size() == 32) ? 0 : 1;
    if (expected_mac.size() == 32) {
        for (size_t i = 0; i < 32; ++i) {
            diff |= (actual_mac[i] ^ expected_mac[i]);
        }
    }
    if (diff != 0) {
        throw std::runtime_error("Incorrect wallet passphrase");
    }
    std::vector<uint8_t> pt = gui_xor_stream_crypt(dk.enc_key, nonce, ct);
    std::string json_str(pt.begin(), pt.end());
    JsonValue keys_val = JsonValue::parse(json_str);
    std::vector<GuiWalletEntry> entries;
    for (const auto& item : keys_val.as_array()) {
        const auto& o = item.as_object();
        entries.push_back({
            o.at("label").as_string(),
            o.at("address").as_string(),
            o.at("pubkey").as_string(),
            o.at("privkey").as_string()
        });
    }
    if (out_verifier_hex) {
        *out_verifier_hex = hash256_hex(dk.enc_key.data(), dk.enc_key.size());
    }
    if (out_salt_hex) {
        *out_salt_hex = obj.at("salt").as_string();
    }
    return entries;
}

static void gui_save_wallet_encrypted(const std::string& path,
                                      const std::vector<GuiWalletEntry>& entries,
                                      const std::string& passphrase,
                                      std::string* out_verifier_hex = nullptr,
                                      std::string* out_salt_hex = nullptr,
                                      bool as_dat = false) {
    if (path.empty()) return;
    fs::path p(path);
    if (p.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(p.parent_path(), ec);
    }
    bool write_dat = as_dat || (path.size() >= 4 && path.compare(path.size() - 4, 4, ".dat") == 0);
    JsonArray keys_arr;
    JsonArray pub_arr;
    for (const auto& e : entries) {
        JsonObject o;
        o["address"] = JsonValue(e.address);
        o["label"] = JsonValue(e.label);
        o["privkey"] = JsonValue(e.privkey_hex);
        o["pubkey"] = JsonValue(e.pubkey_hex);
        keys_arr.emplace_back(std::move(o));

        JsonObject po;
        po["address"] = JsonValue(e.address);
        po["label"] = JsonValue(e.label);
        po["pubkey"] = JsonValue(e.pubkey_hex);
        pub_arr.emplace_back(std::move(po));
    }
    std::string plain_json = JsonValue(std::move(keys_arr)).dump_canonical();
    std::vector<uint8_t> pt(plain_json.begin(), plain_json.end());
    std::vector<uint8_t> salt = gui_random_bytes(16);
    std::vector<uint8_t> nonce = gui_random_bytes(16);
    GuiDerivedKeys dk = gui_derive_wallet_keys(passphrase, salt);
    std::vector<uint8_t> ct = gui_xor_stream_crypt(dk.enc_key, nonce, pt);
    Digest32 mac = gui_compute_mac(dk.mac_key, nonce, ct);

    JsonObject root;
    root["addresses"] = JsonValue(std::move(pub_arr));
    root["ciphertext"] = JsonValue(bytes_to_hex(ct));
    root["encrypted"] = JsonValue(true);
    root["kdf"] = JsonValue(std::string("QP-SHA3-512-100K"));
    root["mac"] = JsonValue(bytes_to_hex(mac));
    root["nonce"] = JsonValue(bytes_to_hex(nonce));
    root["salt"] = JsonValue(bytes_to_hex(salt));
    root["version"] = JsonValue(2);

    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) throw std::runtime_error("Cannot write wallet file: " + path);
        if (write_dat) ofs << "QPWALLET1\n";
        ofs << JsonValue(std::move(root)).dump_canonical() << "\n";
    }
    fs::rename(tmp, path);
    if (out_verifier_hex) {
        *out_verifier_hex = hash256_hex(dk.enc_key.data(), dk.enc_key.size());
    }
    if (out_salt_hex) {
        *out_salt_hex = bytes_to_hex(salt);
    }
}

struct PassphraseStrength {
    int score = 0;
    int level = 0;
    QString label;
    QString color_hex;
};

static PassphraseStrength eval_passphrase_strength(const QString& pass) {
    if (pass.isEmpty()) {
        return {5, 0, "Insecure (Empty passphrase - vulnerable to hacking)", "#dc2626"};
    }
    bool has_lower = false, has_upper = false, has_digit = false, has_sym = false;
    for (QChar ch : pass) {
        if (ch.isLower()) has_lower = true;
        else if (ch.isUpper()) has_upper = true;
        else if (ch.isDigit()) has_digit = true;
        else has_sym = true;
    }
    int classes = (has_lower ? 1 : 0) + (has_upper ? 1 : 0) + (has_digit ? 1 : 0) + (has_sym ? 1 : 0);
    int len = pass.size();
    if (len < 8 || (classes <= 1 && len < 12)) {
        int s = std::min(35, std::max(10, len * 3 + classes * 4));
        return {s, 0, "Weak / Insecure (Vulnerable to hacking - use 12+ mixed chars)", "#dc2626"};
    }
    if ((len >= 12 && classes >= 3) || (len >= 16 && classes >= 2)) {
        int s = std::min(100, 75 + (len - 12) * 2 + classes * 3);
        return {s, 2, "Strong (High level of security)", "#16a34a"};
    }
    int s = std::min(70, 45 + (len - 8) * 3 + classes * 5);
    return {s, 1, "Moderate (Add length and uppercase/digits/symbols)", "#ca8a04"};
}

static std::vector<GuiWalletEntry> gui_load_wallet(const std::string& path) {
    std::vector<GuiWalletEntry> entries;
    if (!fs::exists(path)) return entries;
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) throw std::runtime_error("Cannot open wallet file: " + path);
    std::ostringstream oss;
    oss << ifs.rdbuf();
    std::string content = oss.str();
    if (content.empty()) return entries;
    const std::string magic = "QPWALLET1\n";
    if (content.rfind(magic, 0) == 0) {
        content = content.substr(magic.size());
    }
    JsonValue root = JsonValue::parse(content);
    for (const auto& item : root.as_object().at("keys").as_array()) {
        const auto& o = item.as_object();
        entries.push_back({
            o.at("label").as_string(),
            o.at("address").as_string(),
            o.at("pubkey").as_string(),
            o.at("privkey").as_string()
        });
    }
    return entries;
}

static void gui_save_wallet(const std::string& path, const std::vector<GuiWalletEntry>& entries, bool as_dat = false) {
    if (path.empty()) return;
    fs::path p(path);
    if (p.has_parent_path()) {
        std::error_code ec;
        fs::create_directories(p.parent_path(), ec);
    }
    bool write_dat = as_dat || (path.size() >= 4 && path.compare(path.size() - 4, 4, ".dat") == 0);
    JsonArray arr;
    for (const auto& e : entries) {
        JsonObject o;
        o["address"] = JsonValue(e.address);
        o["label"] = JsonValue(e.label);
        o["privkey"] = JsonValue(e.privkey_hex);
        o["pubkey"] = JsonValue(e.pubkey_hex);
        arr.emplace_back(std::move(o));
    }
    JsonObject root;
    root["keys"] = JsonValue(std::move(arr));
    root["version"] = JsonValue(1);
    std::string tmp = path + ".tmp";
    {
        std::ofstream ofs(tmp, std::ios::binary | std::ios::trunc);
        if (!ofs) throw std::runtime_error("Cannot write wallet file: " + path);
        if (write_dat) ofs << "QPWALLET1\n";
        ofs << JsonValue(std::move(root)).dump_canonical() << "\n";
    }
    fs::rename(tmp, path);
}

static QString pretty_json(const std::string& raw_json) {
    QJsonDocument doc = QJsonDocument::fromJson(QByteArray::fromStdString(raw_json));
    if (doc.isNull()) return QString::fromStdString(raw_json);
    return QString::fromUtf8(doc.toJson(QJsonDocument::Indented));
}

static QString format_bytes_human(uint64_t b) {
    if (b < 1024ULL) return QString::number(b) + " B";
    if (b < 1024ULL * 1024ULL) return QString::number(b / 1024.0, 'f', 2) + " KB";
    return QString::number(b / (1024.0 * 1024.0), 'f', 2) + " MB";
}

static QPixmap qr_matrix_to_pixmap(const QrMatrix& qr, int target_px = 220) {
    int quiet = 4;
    int total = qr.size + quiet * 2;
    QImage img(total, total, QImage::Format_RGB32);
    img.fill(Qt::white);
    for (int r = 0; r < qr.size; ++r) {
        for (int c = 0; c < qr.size; ++c) {
            if (qr.get(r, c)) {
                img.setPixel(c + quiet, r + quiet, qRgb(15, 23, 42));
            }
        }
    }
    return QPixmap::fromImage(img.scaled(target_px, target_px, Qt::KeepAspectRatio, Qt::FastTransformation));
}

static QIcon create_pickaxe_icon() {
    QPixmap pm(16, 16);
    pm.fill(Qt::transparent);
    QPainter p(&pm);
    p.setRenderHint(QPainter::Antialiasing, true);
    p.setPen(QPen(QColor("#92400e"), 2.0, Qt::SolidLine, Qt::RoundCap));
    p.drawLine(3, 13, 11, 5);
    p.setPen(QPen(QColor("#64748b"), 2.2, Qt::SolidLine, Qt::RoundCap));
    p.drawArc(4, 2, 10, 10, 15 * 16, 110 * 16);
    return QIcon(pm);
}

static QWidget* create_splash_widget(QProgressBar*& out_bar, QLabel*& out_step_lbl) {
    auto* w = new QWidget(nullptr, Qt::SplashScreen | Qt::FramelessWindowHint | Qt::WindowStaysOnTopHint);
    w->setFixedSize(440, 200);
    w->setStyleSheet(
        "QWidget { background-color: #f0f7ff; border: 2px solid #0284c7; border-radius: 6px; color: #0c4a6e; }"
        "QLabel { border: none; background: transparent; }"
        "QProgressBar { border: 1px solid #7dd3fc; border-radius: 4px; background-color: #ffffff; height: 14px; text-align: center; color: #0369a1; }"
        "QProgressBar::chunk { background-color: #0284c7; border-radius: 3px; }"
    );
    auto* lay = new QVBoxLayout(w);
    lay->setContentsMargins(24, 22, 24, 18);

    auto* title_lbl = new QLabel("QuickPay Core Wallet");
    title_lbl->setAlignment(Qt::AlignCenter);
    title_lbl->setFont(QFont("Segoe UI", 18, QFont::Bold));
    title_lbl->setStyleSheet("color: #0369a1;");

    out_step_lbl = new QLabel("Loading configuration...");
    out_step_lbl->setAlignment(Qt::AlignCenter);
    out_step_lbl->setFont(QFont("Segoe UI", 9));

    out_bar = new QProgressBar();
    out_bar->setRange(0, 100);
    out_bar->setValue(10);
    out_bar->setTextVisible(false);

    auto* copy_lbl = new QLabel(QString("Copyright (c) 2026 QuickPay Core  |  Build: ") + __DATE__);
    copy_lbl->setAlignment(Qt::AlignCenter);
    copy_lbl->setFont(QFont("Segoe UI", 8));
    copy_lbl->setStyleSheet("color: #0284c7;");

    lay->addWidget(title_lbl);
    lay->addStretch(1);
    lay->addWidget(out_step_lbl);
    lay->addWidget(out_bar);
    lay->addStretch(1);
    lay->addWidget(copy_lbl);
    return w;
}

static void apply_theme(bool dark_mode) {
    if (dark_mode) {
        qApp->setStyleSheet(
            "QMainWindow, QDialog, QWidget { background-color: #1e2430; color: #7dd3fc; }"
            "QMenuBar { background-color: #252d3b; color: #93c5fd; border-bottom: 1px solid #334155; }"
            "QMenuBar::item:selected { background-color: #334155; color: #bae6fd; }"
            "QMenu { background-color: #252d3b; color: #93c5fd; border: 1px solid #334155; }"
            "QMenu::item:selected { background-color: #0284c7; color: #f0f9ff; }"
            "QGroupBox { font-weight: bold; color: #93c5fd; border: 1px solid #3b475c; border-radius: 6px; margin-top: 10px; padding-top: 12px; background-color: #252d3b; }"
            "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; color: #60a5fa; }"
            "QLabel, QCheckBox { color: #93c5fd; background-color: transparent; }"
            "QPushButton { background-color: #0284c7; color: #e0f2fe; border: 1px solid #38bdf8; border-radius: 4px; padding: 5px 10px; font-weight: 600; }"
            "QPushButton:hover { background-color: #0369a1; color: #ffffff; }"
            "QPushButton:pressed { background-color: #075985; }"
            "QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QTableWidget { border: 1px solid #3b475c; border-radius: 4px; padding: 4px; background-color: #2b3444; color: #7dd3fc; selection-background-color: #0284c7; selection-color: #ffffff; }"
            "QHeaderView::section { background-color: #252d3b; color: #93c5fd; border: 1px solid #3b475c; padding: 4px; font-weight: 600; }"
            "QTabWidget::pane { border: 1px solid #3b475c; background-color: #252d3b; border-radius: 4px; }"
            "QTabBar::tab { background-color: #2b3444; color: #7dd3fc; border: 1px solid #3b475c; padding: 5px 12px; border-top-left-radius: 4px; border-top-right-radius: 4px; }"
            "QTabBar::tab:selected { background-color: #0284c7; color: #e0f2fe; font-weight: 600; }"
            "QStatusBar { background-color: #252d3b; color: #7dd3fc; border-top: 1px solid #334155; }"
            "QProgressBar { border: 1px solid #3b475c; border-radius: 3px; background-color: #2b3444; }"
            "QProgressBar::chunk { background-color: #38bdf8; }"
        );
    } else {
        qApp->setStyleSheet(
            "QMainWindow, QDialog, QWidget { background-color: #f0f7ff; color: #0c4a6e; }"
            "QMenuBar { background-color: #e0f2fe; color: #0369a1; border-bottom: 1px solid #bae6fd; }"
            "QMenuBar::item:selected { background-color: #bae6fd; color: #0c4a6e; }"
            "QMenu { background-color: #ffffff; color: #0c4a6e; border: 1px solid #bae6fd; }"
            "QMenu::item:selected { background-color: #0284c7; color: #ffffff; }"
            "QGroupBox { font-weight: bold; color: #0369a1; border: 1px solid #bae6fd; border-radius: 6px; margin-top: 10px; padding-top: 12px; background-color: #ffffff; }"
            "QGroupBox::title { subcontrol-origin: margin; left: 10px; padding: 0 6px; color: #0284c7; }"
            "QLabel, QCheckBox { color: #0c4a6e; background-color: transparent; }"
            "QPushButton { background-color: #0284c7; color: #ffffff; border: none; border-radius: 4px; padding: 5px 10px; font-weight: 600; }"
            "QPushButton:hover { background-color: #0369a1; }"
            "QPushButton:pressed { background-color: #075985; }"
            "QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QTableWidget { border: 1px solid #7dd3fc; border-radius: 4px; padding: 4px; background-color: #ffffff; color: #0c4a6e; selection-background-color: #0284c7; selection-color: #ffffff; }"
            "QHeaderView::section { background-color: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; padding: 4px; font-weight: 600; }"
            "QTabWidget::pane { border: 1px solid #bae6fd; background-color: #ffffff; border-radius: 4px; }"
            "QTabBar::tab { background-color: #e0f2fe; color: #0369a1; border: 1px solid #bae6fd; padding: 5px 12px; border-top-left-radius: 4px; border-top-right-radius: 4px; }"
            "QTabBar::tab:selected { background-color: #0284c7; color: #ffffff; font-weight: 600; }"
            "QStatusBar { background-color: #e0f2fe; color: #0369a1; border-top: 1px solid #bae6fd; }"
            "QProgressBar { border: 1px solid #7dd3fc; border-radius: 3px; background-color: #ffffff; }"
            "QProgressBar::chunk { background-color: #0284c7; }"
        );
    }
}

class QuickPayMainWindow : public QMainWindow {
public:
    QuickPayMainWindow() {
        setWindowTitle("QuickPay Core - Wallet & Quick Pay Barcode");
        load_settings();
        resize(880, 600);
        setup_menus();

        auto* central = new QWidget(this);
        auto* root_layout = new QVBoxLayout(central);

        auto* top_bar = new QHBoxLayout();
        net_combo_ = new QComboBox();
        net_combo_->addItem("testnet", QString("testnet"));
        net_combo_->addItem("mainnet", QString("mainnet"));
        net_combo_->addItem("regtest", QString("regtest"));
        host_edit_ = new QLineEdit("127.0.0.1");
        host_edit_->setMaximumWidth(110);
        port_edit_ = new QLineEdit("28401");
        port_edit_->setMaximumWidth(60);
        token_edit_ = new QLineEdit();
        token_edit_->setPlaceholderText("RPC Token");
        token_edit_->setEchoMode(QLineEdit::Password);
        token_edit_->setMaximumWidth(115);
        wallet_edit_ = new QLineEdit(opt_wallet_path_);
        wallet_edit_->setMaximumWidth(155);

        node_toggle_btn_ = new QPushButton("Start Node");
        refresh_btn_ = new QPushButton("Refresh");

        top_bar->addWidget(new QLabel("Net:"));
        top_bar->addWidget(net_combo_);
        top_bar->addWidget(new QLabel("Host:"));
        top_bar->addWidget(host_edit_);
        top_bar->addWidget(new QLabel("Port:"));
        top_bar->addWidget(port_edit_);
        top_bar->addWidget(token_edit_);
        top_bar->addWidget(new QLabel("Wallet:"));
        top_bar->addWidget(wallet_edit_);
        top_bar->addWidget(node_toggle_btn_);
        top_bar->addWidget(refresh_btn_);
        root_layout->addLayout(top_bar);

        tabs_ = new QTabWidget();
        root_layout->addWidget(tabs_, 1);

        setup_overview_tab();
        setup_send_tab();
        setup_barcode_tab();
        setup_explorer_tab();
        setup_console_tab();

        setCentralWidget(central);
        status_label_ = new QLabel("Initializing QuickPay Core...");
        sync_bar_ = new QProgressBar();
        sync_bar_->setMaximumWidth(130);
        sync_bar_->setRange(0, 100);
        sync_bar_->setValue(0);
        sync_bar_->setTextVisible(false);
        statusBar()->addWidget(status_label_, 1);
        statusBar()->addPermanentWidget(sync_bar_);

        connect(net_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) {
            std::string net_name = net_combo_->currentData().toString().toStdString();
            port_edit_->setText(QString::number(parse_network_name(net_name).default_rpc_port));
            cached_spendable_ = Decimal();
            cached_immature_ = Decimal();
            cached_total_ = Decimal();
            cached_cc_spendable_ = Decimal();
            cached_cc_immature_ = Decimal();
            recent_tx_cache_.clear();
            if (recent_tx_table_) recent_tx_table_->setRowCount(0);
            if (nonce_lbl_) nonce_lbl_->setText("0");
            if (cc_nonce_lbl_) cc_nonce_lbl_->setText("0");
            if (qr_fee_edit_) qr_fee_edit_->clear();
            last_ui_height_ = -1;
            last_ui_mempool_ = -1;
            last_ui_net_.clear();
            update_unit_labels();
            if (embedded_node_ && !node_op_in_flight_.load()) {
                toggle_embedded_node();
            } else {
                refresh_all();
            }
        });
        connect(node_toggle_btn_, &QPushButton::clicked, this, [this]() { toggle_embedded_node(); });
        connect(refresh_btn_, &QPushButton::clicked, this, [this]() {
            last_ui_net_.clear();
            refresh_all();
        });

        reload_wallet_combos();
        update_unit_labels();

        auto* timer = new QTimer(this);
        connect(timer, &QTimer::timeout, this, [this]() { refresh_all(); });
        timer->start(5000);
        QTimer::singleShot(120, this, [this]() { auto_connect_or_start(); });
    }

    ~QuickPayMainWindow() override {
        shutting_down_.store(true);
        stop_embedded_node();
    }

protected:
    void closeEvent(QCloseEvent* event) override {
        save_all_wallets();
        save_settings();
        if (opt_minimize_on_close_) {
            event->ignore();
            showMinimized();
            return;
        }
        stop_embedded_node();
        event->accept();
    }

private:
    bool opt_autostart_ = false;
    bool opt_prune_enabled_ = false;
    int opt_prune_keep_ = 500;
    int opt_db_cache_mb_ = 128;
    bool opt_enable_rpc_ = true;
    bool opt_auto_discover_ = true;
    bool opt_enable_relay_ = true;
    int opt_max_peers_ = 32;
    bool opt_start_minimized_ = false;
    bool opt_minimize_on_close_ = false;
    QString opt_unit_ = "QP";
    bool opt_dark_mode_ = false;
    QString opt_wallet_path_;
    QString opt_imported_dat_path_;

    QComboBox* net_combo_ = nullptr;
    QLineEdit* host_edit_ = nullptr;
    QLineEdit* port_edit_ = nullptr;
    QLineEdit* token_edit_ = nullptr;
    QLineEdit* wallet_edit_ = nullptr;
    QPushButton* node_toggle_btn_ = nullptr;
    QPushButton* refresh_btn_ = nullptr;
    QTabWidget* tabs_ = nullptr;
    QLabel* status_label_ = nullptr;
    QProgressBar* sync_bar_ = nullptr;
    QAction* dark_mode_action_ = nullptr;

    QComboBox* active_addr_combo_ = nullptr;
    QLabel* spendable_lbl_ = nullptr;
    QLabel* immature_lbl_ = nullptr;
    QLabel* total_lbl_ = nullptr;
    QLabel* nonce_lbl_ = nullptr;
    QLabel* wallet_sec_lbl_ = nullptr;
    QPushButton* lock_wallet_btn_ = nullptr;
    QTableWidget* recent_tx_table_ = nullptr;

    QComboBox* send_from_combo_ = nullptr;
    QLabel* cc_spendable_lbl_ = nullptr;
    QLabel* cc_immature_lbl_ = nullptr;
    QLabel* cc_nonce_lbl_ = nullptr;
    QCheckBox* cc_manual_nonce_chk_ = nullptr;
    QLineEdit* cc_manual_nonce_edit_ = nullptr;
    QLineEdit* send_to_edit_ = nullptr;
    QLineEdit* send_amt_edit_ = nullptr;
    QComboBox* send_fee_mode_combo_ = nullptr;
    QComboBox* send_target_combo_ = nullptr;
    QLabel* send_amt_form_lbl_ = nullptr;
    QLabel* send_fee_form_lbl_ = nullptr;
    QLabel* send_fee_rate_lbl_ = nullptr;
    QLineEdit* send_fee_edit_ = nullptr;
    QCheckBox* send_deduct_fee_chk_ = nullptr;

    QComboBox* qr_from_combo_ = nullptr;
    QLineEdit* qr_to_edit_ = nullptr;
    QLineEdit* qr_amt_edit_ = nullptr;
    QLineEdit* qr_fee_edit_ = nullptr;
    QCheckBox* qr_deduct_fee_chk_ = nullptr;
    QLabel* qr_image_lbl_ = nullptr;
    QPlainTextEdit* qr_payload_out_ = nullptr;
    QrMatrix last_qr_matrix_;
    QString last_qr_payload_;

    QPlainTextEdit* qr_scan_input_ = nullptr;
    QComboBox* qr_accept_combo_ = nullptr;
    QLabel* qr_verify_lbl_ = nullptr;

    QLineEdit* explorer_query_edit_ = nullptr;
    QPlainTextEdit* explorer_out_ = nullptr;

    QLineEdit* console_input_ = nullptr;
    QPlainTextEdit* console_out_ = nullptr;
    int console_font_pt_ = 10;

    QDialog* node_win_ = nullptr;
    QLabel* nw_client_ver_ = nullptr;
    QLabel* nw_user_agent_ = nullptr;
    QLabel* nw_data_dir_ = nullptr;
    QLabel* nw_blocks_dir_ = nullptr;
    QLabel* nw_startup_time_ = nullptr;
    QLabel* nw_conns_ = nullptr;
    QLabel* nw_local_addr_ = nullptr;
    QLabel* nw_height_ = nullptr;
    QLabel* nw_last_blk_time_ = nullptr;
    QLabel* nw_mp_txs_ = nullptr;
    QLabel* nw_mp_mem_ = nullptr;
    QLabel* nw_bytes_sent_ = nullptr;
    QLabel* nw_bytes_recv_ = nullptr;
    QTableWidget* nw_peers_table_ = nullptr;

    std::unique_ptr<QuickPayNode> embedded_node_;
    std::unique_ptr<RpcServer> embedded_rpc_;
    std::vector<GuiWalletEntry> wallet_entries_;
    std::vector<JsonObject> recent_tx_cache_;
    std::atomic<bool> refresh_in_flight_{false};
    std::atomic<bool> node_op_in_flight_{false};
    std::atomic<bool> shutting_down_{false};
    std::atomic<uint64_t> qr_gen_seq_{0};
    int64_t last_ui_height_ = -1;
    int64_t last_ui_mempool_ = -1;
    std::string last_ui_active_addr_;
    std::string last_ui_net_;
    QString last_ui_unit_;
    Decimal cached_spendable_;
    Decimal cached_immature_;
    Decimal cached_total_;
    Decimal cached_cc_spendable_;
    Decimal cached_cc_immature_;
    QIcon cached_pickaxe_icon_;
    bool wallet_encrypted_ = false;
    bool wallet_locked_ = false;
    std::string active_passphrase_;
    std::string wallet_verifier_hex_;
    std::string wallet_salt_hex_;

    void save_all_wallets() {
        try {
            if (wallet_encrypted_ && (wallet_locked_ || active_passphrase_.empty())) {
                return;
            }
            if (wallet_edit_) {
                QString cur = wallet_edit_->text().trimmed();
                if (!cur.isEmpty()) {
                    opt_wallet_path_ = cur;
                    if (wallet_encrypted_) {
                        gui_save_wallet_encrypted(cur.toStdString(), wallet_entries_, active_passphrase_,
                                                  &wallet_verifier_hex_, &wallet_salt_hex_);
                    } else {
                        gui_save_wallet(cur.toStdString(), wallet_entries_);
                    }
                }
            }
            if (!opt_imported_dat_path_.isEmpty() && opt_imported_dat_path_ != opt_wallet_path_) {
                if (wallet_encrypted_) {
                    gui_save_wallet_encrypted(opt_imported_dat_path_.toStdString(), wallet_entries_,
                                              active_passphrase_, nullptr, nullptr, true);
                } else {
                    gui_save_wallet(opt_imported_dat_path_.toStdString(), wallet_entries_, true);
                }
            }
        } catch (...) {
        }
    }

    void load_settings() {
        QSettings s("QuickPay", "QuickPayCore");
        opt_autostart_ = s.value("autostart", false).toBool();
        opt_prune_enabled_ = s.value("prune_enabled", false).toBool();
        opt_prune_keep_ = s.value("prune_keep", 500).toInt();
        opt_db_cache_mb_ = s.value("db_cache_mb", 128).toInt();
        opt_enable_rpc_ = s.value("enable_rpc", true).toBool();
        opt_auto_discover_ = s.value("auto_discover", true).toBool();
        opt_enable_relay_ = s.value("enable_relay", true).toBool();
        opt_max_peers_ = s.value("max_peers", 32).toInt();
        opt_start_minimized_ = s.value("start_minimized", false).toBool();
        opt_minimize_on_close_ = s.value("minimize_on_close", false).toBool();
        opt_unit_ = s.value("unit", "QP").toString();
        opt_dark_mode_ = s.value("dark_mode", false).toBool();
        QString default_wallet = QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/wallet.dat";
        if (fs::exists("quickpay_wallet.json")) {
            default_wallet = "quickpay_wallet.json";
        }
        opt_wallet_path_ = s.value("wallet_path", default_wallet).toString();
        opt_imported_dat_path_ = s.value("imported_dat_path", "").toString();
        apply_theme(opt_dark_mode_);
    }

    void save_settings() const {
        QSettings s("QuickPay", "QuickPayCore");
        s.setValue("autostart", opt_autostart_);
        s.setValue("prune_enabled", opt_prune_enabled_);
        s.setValue("prune_keep", opt_prune_keep_);
        s.setValue("db_cache_mb", opt_db_cache_mb_);
        s.setValue("enable_rpc", opt_enable_rpc_);
        s.setValue("auto_discover", opt_auto_discover_);
        s.setValue("enable_relay", opt_enable_relay_);
        s.setValue("max_peers", opt_max_peers_);
        s.setValue("start_minimized", opt_start_minimized_);
        s.setValue("minimize_on_close", opt_minimize_on_close_);
        s.setValue("unit", opt_unit_);
        s.setValue("dark_mode", opt_dark_mode_);
        s.setValue("wallet_path", opt_wallet_path_);
        s.setValue("imported_dat_path", opt_imported_dat_path_);
        QSettings run_reg("HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run", QSettings::NativeFormat);
        if (opt_autostart_) {
            run_reg.setValue("QuickPayCore", "\"" + QApplication::applicationFilePath().replace("/", "\\") + "\"");
        } else {
            run_reg.remove("QuickPayCore");
        }
    }

    bool is_mainnet_net() const {
        return net_combo_ && net_combo_->currentData().toString() == "mainnet";
    }

    QString main_unit_sym() const {
        return is_mainnet_net() ? QString("QPC") : QString("QP");
    }

    QString sub_unit_sym() const {
        return is_mainnet_net() ? QString("QPCu") : QString("QPu");
    }

    QString format_qp_amount(const Decimal& d) const {
        if (opt_unit_ == "sub" || opt_unit_ == "uQP" || opt_unit_ == "QPu" || opt_unit_ == "QPCu") {
            return QString::number(d.raw()) + " " + sub_unit_sym();
        }
        return QString::fromStdString(d.to_string()) + " " + main_unit_sym();
    }

    QString format_qp_amount_str(const std::string& s) const {
        try {
            return format_qp_amount(Decimal::parse(s));
        } catch (...) {
            return QString::fromStdString(s);
        }
    }

    void update_unit_labels() {
        const QString m_sym = main_unit_sym();
        const QString s_sym = sub_unit_sym();
        if (send_amt_form_lbl_) send_amt_form_lbl_->setText("Amount (" + m_sym + "):");
        if (send_fee_form_lbl_) send_fee_form_lbl_->setText("Fee (" + m_sym + "):");
        if (send_fee_mode_combo_ && send_fee_mode_combo_->count() > 1) {
            send_fee_mode_combo_->setItemText(1, "Custom Fee (" + m_sym + ")");
        }
        if (send_fee_rate_lbl_) {
            send_fee_rate_lbl_->setText("Rate: 100 " + s_sym + "/byte | Min threshold: " +
                                        (send_from_combo_ && is_pq_pubkey_hex(
                                             find_wallet_entry(send_from_combo_->currentData().toString().toStdString())
                                                 ? find_wallet_entry(send_from_combo_->currentData().toString().toStdString())->pubkey_hex
                                                 : "")
                                             ? QString("0.00500000 ")
                                             : QString("0.00032000 ")) +
                                        m_sym);
        }
        if (spendable_lbl_) spendable_lbl_->setText(format_qp_amount(cached_spendable_));
        if (immature_lbl_) immature_lbl_->setText(format_qp_amount(cached_immature_));
        if (total_lbl_) total_lbl_->setText(format_qp_amount(cached_total_));
        if (cc_spendable_lbl_) cc_spendable_lbl_->setText(format_qp_amount(cached_cc_spendable_));
        if (cc_immature_lbl_) cc_immature_lbl_->setText(format_qp_amount(cached_cc_immature_));
    }

    JsonValue rpc_call(const std::string& method, const JsonObject& params = {}) {
        std::string host = host_edit_->text().trimmed().toStdString();
        uint16_t port = static_cast<uint16_t>(port_edit_->text().toUInt());
        std::string token = token_edit_->text().toStdString();
        JsonValue resp = RpcClient::call(host, port, method, params, token);
        const auto& obj = resp.as_object();
        if (!obj.at("error").is_null()) {
            throw std::runtime_error(obj.at("error").dump_canonical());
        }
        return obj.at("result");
    }

    void toggle_embedded_node() {
        if (shutting_down_.load() || node_op_in_flight_.exchange(true)) {
            return;
        }
        if (embedded_node_) {
            node_toggle_btn_->setEnabled(false);
            node_toggle_btn_->setText("Stopping...");
            status_label_->setText("Stopping embedded node...");
            auto rpc = std::move(embedded_rpc_);
            auto node = std::move(embedded_node_);
            std::thread([this, rpc = std::move(rpc), node = std::move(node)]() mutable {
                if (rpc) rpc->stop();
                if (node) node->stop();
                rpc.reset();
                node.reset();
                if (shutting_down_.load()) {
                    node_op_in_flight_.store(false);
                    return;
                }
                QMetaObject::invokeMethod(this, [this]() {
                    node_op_in_flight_.store(false);
                    if (shutting_down_.load()) return;
                    node_toggle_btn_->setText("Start Node");
                    node_toggle_btn_->setEnabled(true);
                    sync_bar_->setRange(0, 100);
                    sync_bar_->setValue(0);
                    status_label_->setText("Embedded node stopped");
                    refresh_all();
                }, Qt::QueuedConnection);
            }).detach();
            return;
        }

        std::string net_name = net_combo_->currentData().toString().toStdString();
        std::string rpc_tok = token_edit_->text().toStdString();
        NetworkParams np = parse_network_name(net_name);
        NodeConfig cfg;
        cfg.network = np.type;
        cfg.listen_addr = "0.0.0.0";
        cfg.p2p_port = np.default_p2p_port;
        cfg.rpc_port = np.default_rpc_port;
        std::string local_data_dir = "quickpay_qt_data_" + np.name;
        if (fs::exists(local_data_dir)) {
            cfg.data_dir = local_data_dir;
        } else {
            cfg.data_dir = (QStandardPaths::writableLocation(QStandardPaths::AppDataLocation) + "/data_" + QString::fromStdString(np.name)).toStdString();
        }
        cfg.enable_relay = opt_enable_relay_;
        cfg.max_peers = static_cast<size_t>(std::max(1, opt_max_peers_));
        cfg.db_cache_mb = static_cast<size_t>(std::max(16, opt_db_cache_mb_));
        cfg.prune_keep_blocks = opt_prune_enabled_ ? static_cast<size_t>(std::max(10, opt_prune_keep_)) : 0;
        cfg.enable_rpc = opt_enable_rpc_;
        if (opt_auto_discover_ && np.type == NetworkType::Testnet) {
            cfg.seed_peers.emplace_back("s4.natbox.io", static_cast<uint16_t>(11151));
            cfg.seed_peers.emplace_back("s4.natbox.io", static_cast<uint16_t>(11751));
        }

        node_toggle_btn_->setEnabled(false);
        node_toggle_btn_->setText("Starting...");
        status_label_->setText(QString::fromStdString("Starting embedded " + np.name + " node..."));
        sync_bar_->setRange(0, 0);

        std::thread([this, cfg, rpc_tok, enable_rpc = opt_enable_rpc_]() {
            std::unique_ptr<QuickPayNode> node;
            std::unique_ptr<RpcServer> rpc;
            std::string err;
            try {
                node = std::make_unique<QuickPayNode>(cfg);
                node->start();
                if (enable_rpc) {
                    rpc = std::make_unique<RpcServer>(*node, "127.0.0.1", cfg.rpc_port, rpc_tok);
                    rpc->start();
                }
            } catch (const std::exception& e) {
                err = e.what();
                if (rpc) rpc->stop();
                if (node) node->stop();
                rpc.reset();
                node.reset();
            }

            if (shutting_down_.load()) {
                if (rpc) rpc->stop();
                if (node) node->stop();
                node_op_in_flight_.store(false);
                return;
            }

            QMetaObject::invokeMethod(this, [this, node = std::move(node), rpc = std::move(rpc), err]() mutable {
                node_op_in_flight_.store(false);
                if (shutting_down_.load()) {
                    if (rpc) rpc->stop();
                    if (node) node->stop();
                    return;
                }
                if (!err.empty()) {
                    node_toggle_btn_->setText("Start Node");
                    node_toggle_btn_->setEnabled(true);
                    sync_bar_->setRange(0, 100);
                    sync_bar_->setValue(0);
                    status_label_->setText("Node start failed");
                    QMessageBox::critical(this, "Node Error", QString::fromStdString(err));
                    return;
                }
                embedded_node_ = std::move(node);
                embedded_rpc_ = std::move(rpc);
                if (embedded_rpc_) {
                    port_edit_->setText(QString::number(embedded_rpc_->port()));
                }
                node_toggle_btn_->setText("Stop Node");
                node_toggle_btn_->setEnabled(true);
                refresh_all();
            }, Qt::QueuedConnection);
        }).detach();
    }

    void auto_connect_or_start() {
        const std::string host = host_edit_->text().trimmed().toStdString();
        const uint16_t port = static_cast<uint16_t>(port_edit_->text().toUInt());
        const std::string token = token_edit_->text().toStdString();
        status_label_->setText("Checking local node...");
        std::thread([this, host, port, token]() {
            bool connected = false;
            try {
                JsonValue resp = RpcClient::call(host, port, "getblockchaininfo", {}, token);
                if (resp.as_object().at("error").is_null()) {
                    connected = true;
                }
            } catch (...) {}
            if (shutting_down_.load()) return;
            QMetaObject::invokeMethod(this, [this, connected]() {
                if (shutting_down_.load()) return;
                if (connected) {
                    refresh_all();
                } else if (!embedded_node_ && !node_op_in_flight_.load()) {
                    toggle_embedded_node();
                }
            }, Qt::QueuedConnection);
        }).detach();
    }

    void stop_embedded_node() {
        if (embedded_rpc_) {
            embedded_rpc_->stop();
            embedded_rpc_.reset();
        }
        if (embedded_node_) {
            embedded_node_->stop();
            embedded_node_.reset();
        }
    }

    void setup_menus() {
        QMenu* file_menu = menuBar()->addMenu("&File");
        file_menu->addAction("&New Address...", this, [this]() { create_new_address(); });
        file_menu->addAction("&Import Private Key...", this, [this]() { import_private_key(); });
        file_menu->addAction("&Export Private Key...", this, [this]() { export_private_key(); });
        file_menu->addAction("&Lock / Encrypt Wallet...", this, [this]() { toggle_wallet_lock(); });
        file_menu->addAction("&Unlock Wallet...", this, [this]() { ensure_wallet_unlocked(); });
        file_menu->addSeparator();
        file_menu->addAction("Import &wallet.dat...", this, [this]() { import_wallet_dat(); });
        file_menu->addAction("Export wallet.&dat...", this, [this]() { export_wallet_dat(); });
        file_menu->addAction("&Open Wallet JSON...", this, [this]() {
            QString fp = QFileDialog::getOpenFileName(this, "Select Wallet File", "", "Wallet Files (*.json *.dat)");
            if (!fp.isEmpty()) {
                wallet_edit_->setText(fp);
                opt_wallet_path_ = fp;
                save_settings();
                reload_wallet_combos();
                refresh_all();
            }
        });
        file_menu->addSeparator();
        file_menu->addAction("E&xit", this, [this]() { close(); });

        QMenu* settings_menu = menuBar()->addMenu("&Settings");
        settings_menu->addAction("&Options...", this, [this]() { open_options_dialog(); });
        dark_mode_action_ = settings_menu->addAction("&Dark Mode (Slate Gray / Blue)");
        dark_mode_action_->setCheckable(true);
        dark_mode_action_->setChecked(opt_dark_mode_);
        connect(dark_mode_action_, &QAction::toggled, this, [this](bool checked) {
            opt_dark_mode_ = checked;
            apply_theme(opt_dark_mode_);
            save_settings();
        });

        QMenu* pay_menu = menuBar()->addMenu("&Payments");
        pay_menu->addAction("&Send Payment (Coin Control)...", this, [this]() { tabs_->setCurrentIndex(1); });
        pay_menu->addAction("&Create Quick Pay Barcode (Payer)...", this, [this]() { tabs_->setCurrentIndex(2); });
        pay_menu->addAction("&Accept Quick Pay Barcode (Recipient)...", this, [this]() { tabs_->setCurrentIndex(2); });
        pay_menu->addAction("&Block & Tx Explorer...", this, [this]() { tabs_->setCurrentIndex(3); });

        QMenu* node_menu = menuBar()->addMenu("&Node");
        node_menu->addAction("&Node Window (Info, Traffic, Peers)...", this, [this]() { open_node_window(); });
        node_menu->addAction("Start / Stop &Embedded Node", this, [this]() { toggle_embedded_node(); });
        node_menu->addAction("Add &Peer...", this, [this]() { connect_custom_peer(); });
        node_menu->addAction("Debug &Console...", this, [this]() { tabs_->setCurrentIndex(4); });

        QMenu* help_menu = menuBar()->addMenu("&Help");
        help_menu->addAction("&Command-Line & RPC Reference", this, [this]() {
            QMessageBox::information(
                this,
                "QuickPay Core RPC & CLI Reference",
                "Node & Explorer RPC Commands:\n"
                "  getblockchaininfo      - Chain height, ASERT difficulty, tip hash, sync state\n"
                "  getnetworkinfo         - Network params, cache, pruning, local address\n"
                "  getblock <h|hash>      - Full block header, miner, nonce, and transactions\n"
                "  gettx <tx_id>          - Transaction details, addresses, fee, confirmations\n"
                "  getaddresstxs <addr>   - Address balance, nonce, and full tx history\n"
                "  getmempoolinfo         - Pending transaction count and IDs\n"
                "  estimatefee [blk] [w]  - Fee estimation for target confirmation blocks\n"
                "  getpeerinfo            - Connected peer heights, latency, and scores");
        });
        help_menu->addAction("&Protocol Specification (QKH-TLV-3S)", this, [this]() {
            QMessageBox::information(
                this,
                "QuickPay Protocol Specification",
                "Protocol Stack:\n"
                "  - Wire Framing : QKH-TLV-3S (3-Segment TLV + Canonical JSON)\n"
                "  - Proof of Work: QP-Hash256 (Double-SHA3-256)\n"
                "  - Difficulty   : Deterministic Q16 ASERT per-block target adjustment\n"
                "  - State Model  : Account-based QKH addresses with sequential nonces\n"
                "  - Precision    : Decimal8 (Mainnet: 1 QPC = 100,000,000 QPCu | Testnet: 1 QP = 100,000,000 QPu)\n"
                "  - Barcode Pay  : QPQR1 mutual signature (Payer -> Recipient counter-sign)\n"
                "  - P2P Gossip   : Auto-seed + GETADDR/ADDR + pipelined IBD & orphan walk-back");
        });
        help_menu->addSeparator();
        help_menu->addAction("&About QuickPay Core", this, [this]() {
            QMessageBox::about(
                this,
                "About QuickPay Core",
                "QuickPay Core v1.1.0\n\n"
                "Original QuickPay Blockchain Core Wallet & Node\n"
                "Built with Qt 6 Widgets & QuickPay C++20 Core Engine");
        });
    }

    void open_options_dialog() {
        QDialog dlg(this);
        dlg.setWindowTitle("QuickPay Core - Options");
        dlg.resize(520, 460);
        auto* lay = new QVBoxLayout(&dlg);
        auto* o_tabs = new QTabWidget(&dlg);
        lay->addWidget(o_tabs);

        auto* main_pg = new QWidget();
        auto* main_f = new QFormLayout(main_pg);
        auto* autostart_chk = new QCheckBox("Start QuickPay Core on system login");
        autostart_chk->setChecked(opt_autostart_);
        auto* prune_chk = new QCheckBox("Prune block storage");
        prune_chk->setChecked(opt_prune_enabled_);
        auto* prune_spin = new QSpinBox();
        prune_spin->setRange(10, 100000);
        prune_spin->setValue(opt_prune_keep_);
        prune_spin->setEnabled(opt_prune_enabled_);
        connect(prune_chk, &QCheckBox::toggled, prune_spin, &QSpinBox::setEnabled);
        auto* cache_spin = new QSpinBox();
        cache_spin->setRange(16, 4096);
        cache_spin->setValue(opt_db_cache_mb_);
        cache_spin->setSuffix(" MB");
        auto* rpc_chk = new QCheckBox("Enable JSON-RPC server");
        rpc_chk->setChecked(opt_enable_rpc_);
        main_f->addRow(autostart_chk);
        main_f->addRow(prune_chk);
        main_f->addRow("Keep last blocks:", prune_spin);
        main_f->addRow("Database cache size:", cache_spin);
        main_f->addRow(rpc_chk);
        o_tabs->addTab(main_pg, "Main");

        auto* net_pg = new QWidget();
        auto* net_f = new QFormLayout(net_pg);
        auto* discover_chk = new QCheckBox("Auto-discover active peers (VPS seed & GETADDR/ADDR)");
        discover_chk->setChecked(opt_auto_discover_);
        auto* relay_chk = new QCheckBox("Enable block & transaction relay");
        relay_chk->setChecked(opt_enable_relay_);
        auto* maxp_spin = new QSpinBox();
        maxp_spin->setRange(1, 128);
        maxp_spin->setValue(opt_max_peers_);
        net_f->addRow(discover_chk);
        net_f->addRow(relay_chk);
        net_f->addRow("Max peer connections:", maxp_spin);
        o_tabs->addTab(net_pg, "Network");

        auto* win_pg = new QWidget();
        auto* win_f = new QFormLayout(win_pg);
        auto* min_start_chk = new QCheckBox("Start minimized");
        min_start_chk->setChecked(opt_start_minimized_);
        auto* min_close_chk = new QCheckBox("Minimize instead of exit on close");
        min_close_chk->setChecked(opt_minimize_on_close_);
        win_f->addRow(min_start_chk);
        win_f->addRow(min_close_chk);
        o_tabs->addTab(win_pg, "Window");

        auto* disp_pg = new QWidget();
        auto* disp_f = new QFormLayout(disp_pg);
        auto* unit_combo = new QComboBox();
        unit_combo->addItem(main_unit_sym() + " (1.00000000)", QString("main"));
        unit_combo->addItem(sub_unit_sym() + " (smallest unit: 0.00000001 " + main_unit_sym() + ")", QString("sub"));
        bool is_sub = (opt_unit_ == "sub" || opt_unit_ == "uQP" || opt_unit_ == "QPu" || opt_unit_ == "QPCu");
        unit_combo->setCurrentIndex(is_sub ? 1 : 0);
        disp_f->addRow("Unit to show amounts in:", unit_combo);
        o_tabs->addTab(disp_pg, "Display");

        auto* btn_row = new QHBoxLayout();
        auto* reset_btn = new QPushButton("Reset Options");
        auto* bbox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        btn_row->addWidget(reset_btn);
        btn_row->addStretch(1);
        btn_row->addWidget(bbox);
        lay->addLayout(btn_row);

        connect(reset_btn, &QPushButton::clicked, &dlg, [&]() {
            autostart_chk->setChecked(false);
            prune_chk->setChecked(false);
            prune_spin->setValue(500);
            cache_spin->setValue(128);
            rpc_chk->setChecked(true);
            discover_chk->setChecked(true);
            relay_chk->setChecked(true);
            maxp_spin->setValue(32);
            min_start_chk->setChecked(false);
            min_close_chk->setChecked(false);
            unit_combo->setCurrentIndex(0);
        });
        connect(bbox, &QDialogButtonBox::accepted, &dlg, &QDialog::accept);
        connect(bbox, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);

        if (dlg.exec() == QDialog::Accepted) {
            opt_autostart_ = autostart_chk->isChecked();
            opt_prune_enabled_ = prune_chk->isChecked();
            opt_prune_keep_ = prune_spin->value();
            opt_db_cache_mb_ = cache_spin->value();
            opt_enable_rpc_ = rpc_chk->isChecked();
            opt_auto_discover_ = discover_chk->isChecked();
            opt_enable_relay_ = relay_chk->isChecked();
            opt_max_peers_ = maxp_spin->value();
            opt_start_minimized_ = min_start_chk->isChecked();
            opt_minimize_on_close_ = min_close_chk->isChecked();
            opt_unit_ = unit_combo->currentData().toString();
            save_settings();
            last_ui_unit_.clear();
            update_unit_labels();
            refresh_all();
        }
    }

    void ensure_node_window() {
        if (node_win_) return;
        node_win_ = new QDialog(this);
        node_win_->setWindowTitle("QuickPay Core - Node Window");
        node_win_->resize(660, 480);
        auto* lay = new QVBoxLayout(node_win_);
        auto* n_tabs = new QTabWidget(node_win_);
        lay->addWidget(n_tabs);

        auto* info_pg = new QWidget();
        auto* info_lay = new QVBoxLayout(info_pg);

        auto* gen_box = new QGroupBox("General");
        auto* gen_f = new QFormLayout(gen_box);
        nw_client_ver_ = new QLabel("-");
        nw_user_agent_ = new QLabel("-");
        nw_data_dir_ = new QLabel("-");
        nw_blocks_dir_ = new QLabel("-");
        nw_startup_time_ = new QLabel("-");
        gen_f->addRow("Client version:", nw_client_ver_);
        gen_f->addRow("User Agent:", nw_user_agent_);
        gen_f->addRow("Data directory:", nw_data_dir_);
        gen_f->addRow("Block directory:", nw_blocks_dir_);
        gen_f->addRow("Startup time:", nw_startup_time_);
        info_lay->addWidget(gen_box);

        auto* net_box = new QGroupBox("Network");
        auto* net_f = new QFormLayout(net_box);
        nw_conns_ = new QLabel("0");
        nw_local_addr_ = new QLabel("-");
        net_f->addRow("Number of connections:", nw_conns_);
        net_f->addRow("Local address:", nw_local_addr_);
        info_lay->addWidget(net_box);

        auto* blk_box = new QGroupBox("Blockchain");
        auto* blk_f = new QFormLayout(blk_box);
        nw_height_ = new QLabel("0");
        nw_last_blk_time_ = new QLabel("-");
        blk_f->addRow("Current block height:", nw_height_);
        blk_f->addRow("Last block timestamp:", nw_last_blk_time_);
        info_lay->addWidget(blk_box);

        auto* mp_box = new QGroupBox("Memory Pool");
        auto* mp_f = new QFormLayout(mp_box);
        nw_mp_txs_ = new QLabel("0");
        nw_mp_mem_ = new QLabel("0 B");
        mp_f->addRow("Current number of transactions:", nw_mp_txs_);
        mp_f->addRow("Memory usage:", nw_mp_mem_);
        info_lay->addWidget(mp_box);
        n_tabs->addTab(info_pg, "Information");

        auto* traf_pg = new QWidget();
        auto* traf_lay = new QVBoxLayout(traf_pg);
        auto* traf_box = new QGroupBox("Network Traffic");
        auto* traf_f = new QFormLayout(traf_box);
        nw_bytes_sent_ = new QLabel("0 B");
        nw_bytes_recv_ = new QLabel("0 B");
        auto* reset_traf_btn = new QPushButton("Reset Traffic Counters");
        traf_f->addRow("Bytes Sent:", nw_bytes_sent_);
        traf_f->addRow("Bytes Received:", nw_bytes_recv_);
        traf_f->addRow("", reset_traf_btn);
        traf_lay->addWidget(traf_box);
        traf_lay->addStretch(1);
        connect(reset_traf_btn, &QPushButton::clicked, this, [this]() {
            if (embedded_node_) embedded_node_->reset_traffic_stats();
            refresh_all();
        });
        n_tabs->addTab(traf_pg, "Network Traffic");

        auto* peers_pg = new QWidget();
        auto* peers_lay = new QVBoxLayout(peers_pg);
        nw_peers_table_ = new QTableWidget(0, 6);
        nw_peers_table_->setHorizontalHeaderLabels({"ID", "Endpoint", "Height", "Ping (ms)", "Direction", "Score"});
        nw_peers_table_->horizontalHeader()->setStretchLastSection(true);
        nw_peers_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        peers_lay->addWidget(nw_peers_table_);
        n_tabs->addTab(peers_pg, "Peers");
    }

    void open_node_window() {
        ensure_node_window();
        refresh_all();
        node_win_->show();
        node_win_->raise();
        node_win_->activateWindow();
    }

    void connect_custom_peer() {
        bool ok = false;
        QString ep = QInputDialog::getText(this, "Connect Peer", "Peer endpoint (host:port):", QLineEdit::Normal, "s4.natbox.io:11151", &ok);
        if (!ok || ep.trimmed().isEmpty()) return;
        std::string s = ep.trimmed().toStdString();
        auto colon = s.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= s.size()) {
            QMessageBox::warning(this, "Invalid Endpoint", "Use host:port format.");
            return;
        }
        try {
            if (!embedded_node_) {
                QMessageBox::information(this, "External Node", "Start the Embedded Node to add outbound peers directly.");
                return;
            }
            bool res = embedded_node_->connect_peer(s.substr(0, colon), static_cast<uint16_t>(std::stoi(s.substr(colon + 1))));
            QMessageBox::information(this, "Peer Connection", res ? "Connected to peer." : "Failed to connect to peer.");
            refresh_all();
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Peer Error", e.what());
        }
    }

    void update_security_ui() {
        if (wallet_sec_lbl_) {
            if (!wallet_encrypted_) {
                wallet_sec_lbl_->setText("Unencrypted (Insecure - No Passphrase)");
                wallet_sec_lbl_->setStyleSheet("color: #dc2626; font-weight: 600;");
            } else if (wallet_locked_) {
                wallet_sec_lbl_->setText("Encrypted & Locked");
                wallet_sec_lbl_->setStyleSheet("color: #16a34a; font-weight: 600;");
            } else {
                wallet_sec_lbl_->setText("Encrypted (Unlocked)");
                wallet_sec_lbl_->setStyleSheet("color: #0284c7; font-weight: 600;");
            }
        }
        if (lock_wallet_btn_) {
            if (!wallet_encrypted_) {
                lock_wallet_btn_->setText("Encrypt & Lock");
            } else if (wallet_locked_) {
                lock_wallet_btn_->setText("Unlock Wallet");
            } else {
                lock_wallet_btn_->setText("Lock Wallet");
            }
        }
    }

    bool ensure_wallet_unlocked() {
        if (!wallet_encrypted_ || !wallet_locked_) return true;
        bool ok = false;
        QString pass = QInputDialog::getText(
            this,
            "Unlock Wallet",
            "Enter wallet passphrase to unlock:",
            QLineEdit::Password,
            "",
            &ok);
        if (!ok || pass.isEmpty()) return false;
        try {
            std::string wpath = wallet_edit_ ? wallet_edit_->text().trimmed().toStdString() : opt_wallet_path_.toStdString();
            std::string ver, slt;
            auto decrypted = gui_decrypt_wallet(wpath, pass.toStdString(), &ver, &slt);
            wallet_entries_ = std::move(decrypted);
            active_passphrase_ = pass.toStdString();
            wallet_verifier_hex_ = ver;
            wallet_salt_hex_ = slt;
            wallet_locked_ = false;
            update_security_ui();
            return true;
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Unlock Failed", e.what());
            return false;
        }
    }

    bool verify_wallet_passphrase(const std::string& pass, std::vector<GuiWalletEntry>* out_decrypted = nullptr) const {
        std::string wpath = wallet_edit_ ? wallet_edit_->text().trimmed().toStdString() : opt_wallet_path_.toStdString();
        if (wallet_locked_ || out_decrypted != nullptr) {
            auto dec = gui_decrypt_wallet(wpath, pass);
            if (out_decrypted) *out_decrypted = std::move(dec);
            return true;
        }
        if (wallet_salt_hex_.empty() || wallet_verifier_hex_.empty()) {
            gui_decrypt_wallet(wpath, pass);
            return true;
        }
        GuiDerivedKeys dk = gui_derive_wallet_keys(pass, hex_to_bytes(wallet_salt_hex_));
        return hash256_hex(dk.enc_key.data(), dk.enc_key.size()) == wallet_verifier_hex_;
    }

    void lock_or_encrypt_wallet_dialog() {
        if (wallet_encrypted_ && !wallet_locked_) {
            save_all_wallets();
            for (auto& e : wallet_entries_) {
                e.privkey_hex.clear();
            }
            active_passphrase_.clear();
            wallet_locked_ = true;
            update_security_ui();
            QMessageBox::information(this, "Wallet Locked", "Wallet keys have been locked in memory and encrypted on disk.");
            return;
        }
        if (wallet_encrypted_ && wallet_locked_) {
            ensure_wallet_unlocked();
            return;
        }

        QDialog dlg(this);
        dlg.setWindowTitle("Encrypt & Lock Wallet with Passphrase");
        dlg.resize(460, 260);
        auto* lay = new QVBoxLayout(&dlg);
        auto* info_lbl = new QLabel("Set a strong passphrase to encrypt your wallet private keys on disk.\nYou will need this passphrase to unlock the wallet or export any private key.");
        info_lbl->setWordWrap(true);
        lay->addWidget(info_lbl);

        auto* form = new QFormLayout();
        auto* pass1 = new QLineEdit();
        pass1->setEchoMode(QLineEdit::Password);
        pass1->setPlaceholderText("Enter passphrase");
        auto* pass2 = new QLineEdit();
        pass2->setEchoMode(QLineEdit::Password);
        pass2->setPlaceholderText("Confirm passphrase");
        auto* show_chk = new QCheckBox("Show passphrase");

        auto* meter = new QProgressBar();
        meter->setRange(0, 100);
        meter->setValue(5);
        meter->setTextVisible(false);
        meter->setFixedHeight(12);
        auto* strength_lbl = new QLabel("Insecure (Empty passphrase - vulnerable to hacking)");
        strength_lbl->setWordWrap(true);

        form->addRow("Passphrase:", pass1);
        form->addRow("Confirm:", pass2);
        form->addRow("", show_chk);
        form->addRow("Security Meter:", meter);
        form->addRow("Strength:", strength_lbl);
        lay->addLayout(form);

        auto update_meter = [pass1, meter, strength_lbl]() {
            PassphraseStrength st = eval_passphrase_strength(pass1->text());
            meter->setValue(st.score);
            meter->setStyleSheet(QString("QProgressBar { border: 1px solid #64748b; border-radius: 3px; background-color: #1e293b; } QProgressBar::chunk { background-color: %1; border-radius: 2px; }").arg(st.color_hex));
            strength_lbl->setText(st.label);
            strength_lbl->setStyleSheet(QString("color: %1; font-weight: 600;").arg(st.color_hex));
        };
        update_meter();

        connect(pass1, &QLineEdit::textChanged, &dlg, [update_meter](const QString&) { update_meter(); });
        connect(show_chk, &QCheckBox::toggled, &dlg, [pass1, pass2](bool checked) {
            auto mode = checked ? QLineEdit::Normal : QLineEdit::Password;
            pass1->setEchoMode(mode);
            pass2->setEchoMode(mode);
        });

        auto* btns = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
        lay->addWidget(btns);
        connect(btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        connect(btns, &QDialogButtonBox::accepted, &dlg, [&]() {
            if (pass1->text().isEmpty()) {
                QMessageBox::warning(&dlg, "Invalid Passphrase", "Passphrase cannot be empty.");
                return;
            }
            if (pass1->text() != pass2->text()) {
                QMessageBox::warning(&dlg, "Mismatch", "Passphrases do not match.");
                return;
            }
            PassphraseStrength st = eval_passphrase_strength(pass1->text());
            if (st.level == 0) {
                auto ans = QMessageBox::warning(
                    &dlg,
                    "Weak Passphrase",
                    "This passphrase is Weak / Insecure and vulnerable to hacking.\nDo you still want to use it?",
                    QMessageBox::Yes | QMessageBox::No,
                    QMessageBox::No);
                if (ans != QMessageBox::Yes) return;
            }
            dlg.accept();
        });

        if (dlg.exec() != QDialog::Accepted) return;

        try {
            wallet_encrypted_ = true;
            active_passphrase_ = pass1->text().toStdString();
            wallet_locked_ = false;
            save_all_wallets();
            for (auto& e : wallet_entries_) {
                e.privkey_hex.clear();
            }
            active_passphrase_.clear();
            wallet_locked_ = true;
            update_security_ui();
            QMessageBox::information(this, "Wallet Encrypted & Locked",
                                     "Your wallet is now encrypted with your passphrase and locked.");
        } catch (const std::exception& e) {
            wallet_encrypted_ = false;
            wallet_locked_ = false;
            active_passphrase_.clear();
            update_security_ui();
            QMessageBox::critical(this, "Encryption Error", e.what());
        }
    }

    void toggle_wallet_lock() {
        lock_or_encrypt_wallet_dialog();
    }

    void create_new_address() {
        if (!ensure_wallet_unlocked()) return;
        bool ok = false;
        QString lbl = QInputDialog::getText(
            this,
            "New Address (Quantum-Resistant 0x03)",
            "Label (optional):",
            QLineEdit::Normal,
            "",
            &ok);
        if (!ok) return;
        try {
            auto priv = gui_random_privkey();
            auto pub = derive_pq_public_key(priv);
            std::string addr = derive_qkh_address(pub);
            wallet_entries_.push_back({lbl.trimmed().toStdString(), addr, bytes_to_hex(pub), bytes_to_hex(priv)});
            save_all_wallets();
            reload_wallet_combos();
            int idx = active_addr_combo_->findData(QString::fromStdString(addr));
            if (idx >= 0) active_addr_combo_->setCurrentIndex(idx);
            refresh_all();
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Wallet Error", e.what());
        }
    }

    void import_private_key() {
        if (!ensure_wallet_unlocked()) return;
        bool ok = false;
        QString priv_hex = QInputDialog::getText(this, "Import Private Key", "32-byte Private Key (64 hex chars):", QLineEdit::Normal, "", &ok);
        if (!ok || priv_hex.trimmed().isEmpty()) return;
        QString lbl = QInputDialog::getText(this, "Import Private Key", "Label (optional):", QLineEdit::Normal, "", &ok);
        if (!ok) return;
        try {
            std::vector<uint8_t> priv = hex_to_bytes(priv_hex.trimmed().toStdString());
            bool all_zero = std::all_of(priv.begin(), priv.end(), [](uint8_t b) { return b == 0; });
            if (priv.size() != 32 || all_zero) {
                throw std::runtime_error("Private key must be 32 non-zero bytes (64 hex chars)");
            }
            auto key_type_choice = QMessageBox::question(
                this,
                "Key Type",
                "Import this private key as a Quantum-Resistant (0x03 QP-PQ-SHA3) address?\n\n"
                "Yes = Quantum-Resistant (0x03, recommended for height >= 10000)\n"
                "No = Legacy Ed25519 (0x02)",
                QMessageBox::Yes | QMessageBox::No,
                QMessageBox::Yes);
            auto pub = (key_type_choice == QMessageBox::Yes)
                           ? derive_pq_public_key(priv)
                           : gui_derive_pubkey(priv);
            std::string addr = derive_qkh_address(pub);
            if (!find_wallet_entry(addr)) {
                wallet_entries_.push_back({lbl.trimmed().toStdString(), addr, bytes_to_hex(pub), bytes_to_hex(priv)});
                save_all_wallets();
            }
            reload_wallet_combos();
            int idx = active_addr_combo_->findData(QString::fromStdString(addr));
            if (idx >= 0) active_addr_combo_->setCurrentIndex(idx);
            refresh_all();
            QMessageBox::information(this, "Key Imported", QString::fromStdString("Address:\n" + addr));
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Import Error", e.what());
        }
    }

    void export_private_key() {
        std::string addr = active_addr_combo_->currentData().toString().toStdString();
        const GuiWalletEntry* e = find_wallet_entry(addr);
        if (!e) {
            QMessageBox::warning(this, "Export Key", "No active address selected in wallet.");
            return;
        }
        std::string pub_hex = e->pubkey_hex;
        std::string priv_hex = e->privkey_hex;
        if (wallet_encrypted_) {
            bool ok = false;
            QString pass = QInputDialog::getText(
                this,
                "Passphrase Required",
                "Wallet is encrypted. Enter your passphrase to export private key:",
                QLineEdit::Password,
                "",
                &ok);
            if (!ok || pass.isEmpty()) return;
            try {
                std::vector<GuiWalletEntry> dec;
                if (!verify_wallet_passphrase(pass.toStdString(), &dec)) {
                    QMessageBox::critical(this, "Authentication Failed", "Incorrect wallet passphrase.");
                    return;
                }
                bool found = false;
                for (const auto& item : dec) {
                    if (item.address == addr) {
                        pub_hex = item.pubkey_hex;
                        priv_hex = item.privkey_hex;
                        found = true;
                        break;
                    }
                }
                if (!found || priv_hex.empty()) {
                    QMessageBox::warning(this, "Export Key", "Private key not found for selected address.");
                    return;
                }
            } catch (const std::exception& ex) {
                QMessageBox::critical(this, "Authentication Failed", ex.what());
                return;
            }
        }
        auto reply = QMessageBox::warning(
            this,
            "Security Warning",
            "Anyone with your private key can spend all funds in this address.\nAre you sure you want to display it?",
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (reply != QMessageBox::Yes) return;

        QDialog dlg(this);
        dlg.setWindowTitle("Export / Dump Keys");
        dlg.resize(620, 260);
        auto* lay = new QVBoxLayout(&dlg);
        auto* form = new QFormLayout();

        auto* addr_ed = new QLineEdit(QString::fromStdString(addr));
        addr_ed->setReadOnly(true);
        auto* pub_ed = new QLineEdit(QString::fromStdString(pub_hex));
        pub_ed->setReadOnly(true);
        auto* priv_ed = new QLineEdit(QString::fromStdString(priv_hex));
        priv_ed->setReadOnly(true);

        auto make_row = [&](const QString& label, QLineEdit* ed) {
            auto* row = new QHBoxLayout();
            auto* cp = new QPushButton("Copy");
            row->addWidget(ed, 1);
            row->addWidget(cp);
            connect(cp, &QPushButton::clicked, &dlg, [ed]() {
                QApplication::clipboard()->setText(ed->text());
            });
            form->addRow(label, row);
        };
        make_row("QKH Address:", addr_ed);
        make_row("Compressed Public Key:", pub_ed);
        make_row("Private Key (Hex):", priv_ed);
        lay->addLayout(form);

        auto* close_btns = new QDialogButtonBox(QDialogButtonBox::Close);
        connect(close_btns, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
        lay->addWidget(close_btns);
        dlg.exec();
    }

    void import_wallet_dat() {
        QString fp = QFileDialog::getOpenFileName(this, "Import wallet.dat", "", "Wallet Data (wallet.dat);;All Files (*.*)");
        if (fp.isEmpty()) return;
        try {
            auto imported = gui_load_wallet(fp.toStdString());
            size_t added = 0;
            for (const auto& item : imported) {
                if (!find_wallet_entry(item.address)) {
                    wallet_entries_.push_back(item);
                    ++added;
                }
            }
            opt_imported_dat_path_ = fp;
            save_all_wallets();
            save_settings();
            reload_wallet_combos();
            refresh_all();
            QMessageBox::information(this, "Import wallet.dat", QString("Imported %1 new address(es).").arg(added));
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Import wallet.dat Error", e.what());
        }
    }

    void export_wallet_dat() {
        QString fp = QFileDialog::getSaveFileName(this, "Export wallet.dat", "wallet.dat", "Wallet Data (*.dat)");
        if (fp.isEmpty()) return;
        try {
            opt_imported_dat_path_ = fp;
            gui_save_wallet(fp.toStdString(), wallet_entries_, true);
            save_settings();
            QMessageBox::information(this, "Export wallet.dat", "Exported wallet.dat successfully.");
        } catch (const std::exception& e) {
            QMessageBox::critical(this, "Export wallet.dat Error", e.what());
        }
    }

    void reload_wallet_combos() {
        std::string wpath = wallet_edit_->text().toStdString();
        try {
            if (gui_is_wallet_encrypted(wpath)) {
                wallet_encrypted_ = true;
                if (wallet_locked_ || active_passphrase_.empty()) {
                    wallet_locked_ = true;
                    wallet_entries_ = gui_load_wallet_public(wpath);
                } else {
                    wallet_entries_ = gui_decrypt_wallet(wpath, active_passphrase_, &wallet_verifier_hex_, &wallet_salt_hex_);
                    wallet_locked_ = false;
                }
            } else {
                wallet_encrypted_ = false;
                wallet_locked_ = false;
                active_passphrase_.clear();
                wallet_verifier_hex_.clear();
                wallet_salt_hex_.clear();
                wallet_entries_ = gui_load_wallet(wpath);
            }
        } catch (...) {
            wallet_entries_.clear();
        }
        update_security_ui();
        auto populate = [&](QComboBox* cb) {
            QString prev = cb->currentData().toString();
            cb->clear();
            for (const auto& e : wallet_entries_) {
                QString text = e.label.empty()
                    ? QString::fromStdString(e.address)
                    : QString::fromStdString(e.label + " (" + e.address + ")");
                cb->addItem(text, QString::fromStdString(e.address));
            }
            int idx = cb->findData(prev);
            if (idx >= 0) cb->setCurrentIndex(idx);
        };
        populate(active_addr_combo_);
        populate(send_from_combo_);
        populate(qr_from_combo_);
        populate(qr_accept_combo_);
    }

    const GuiWalletEntry* find_wallet_entry(const std::string& addr) const {
        for (const auto& e : wallet_entries_) {
            if (e.address == addr) return &e;
        }
        return nullptr;
    }

    void update_coin_control_info() {
        QString addr = send_from_combo_->currentData().toString();
        if (addr.isEmpty()) {
            cached_cc_spendable_ = Decimal();
            cached_cc_immature_ = Decimal();
            cc_spendable_lbl_->setText(format_qp_amount(Decimal()));
            cc_immature_lbl_->setText(format_qp_amount(Decimal()));
            cc_nonce_lbl_->setText("0");
            return;
        }
        try {
            JsonObject bp;
            bp["address"] = JsonValue(addr.toStdString());
            JsonValue br = rpc_call("getbalance", bp);
            const auto& bo = br.as_object();
            cached_cc_spendable_ = Decimal::parse(bo.at("balance").as_string());
            cached_cc_immature_ = Decimal::parse(bo.at("immature_balance").as_string());
            cc_spendable_lbl_->setText(format_qp_amount(cached_cc_spendable_));
            cc_immature_lbl_->setText(format_qp_amount(cached_cc_immature_));
            cc_nonce_lbl_->setText(QString::number(bo.at("nonce").as_int()));
        } catch (...) {
        }
    }

    void setup_overview_tab() {
        auto* page = new QWidget();
        auto* lay = new QVBoxLayout(page);

        auto* addr_row = new QHBoxLayout();
        active_addr_combo_ = new QComboBox();
        auto* new_addr_btn = new QPushButton("New Address");
        auto* copy_addr_btn = new QPushButton("Copy Address");
        auto* export_key_btn = new QPushButton("Export / Dump Key");
        lock_wallet_btn_ = new QPushButton("Encrypt & Lock");
        addr_row->addWidget(new QLabel("Active Address:"));
        addr_row->addWidget(active_addr_combo_, 1);
        addr_row->addWidget(new_addr_btn);
        addr_row->addWidget(copy_addr_btn);
        addr_row->addWidget(export_key_btn);
        addr_row->addWidget(lock_wallet_btn_);
        lay->addLayout(addr_row);

        auto* bal_box = new QGroupBox("Balances");
        auto* bal_form = new QFormLayout(bal_box);
        spendable_lbl_ = new QLabel("0.00000000 QP");
        immature_lbl_ = new QLabel("0.00000000 QP");
        total_lbl_ = new QLabel("0.00000000 QP");
        nonce_lbl_ = new QLabel("0");
        wallet_sec_lbl_ = new QLabel("Unencrypted (Insecure - No Passphrase)");
        bal_form->addRow("Spendable:", spendable_lbl_);
        bal_form->addRow("Immature (Mining):", immature_lbl_);
        bal_form->addRow("Wallet Total:", total_lbl_);
        bal_form->addRow("Account Nonce:", nonce_lbl_);
        bal_form->addRow("Wallet Security:", wallet_sec_lbl_);
        lay->addWidget(bal_box);

        recent_tx_table_ = new QTableWidget(0, 6);
        recent_tx_table_->setHorizontalHeaderLabels({"Direction", "Amount", "Confirmations", "Height", "Counterparty", "Tx / Block Hash"});
        recent_tx_table_->horizontalHeader()->setStretchLastSection(true);
        recent_tx_table_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        recent_tx_table_->setSelectionBehavior(QAbstractItemView::SelectRows);
        recent_tx_table_->setSelectionMode(QAbstractItemView::SingleSelection);
        lay->addWidget(new QLabel("Recent Transactions (double-click for details):"));
        lay->addWidget(recent_tx_table_, 1);

        connect(recent_tx_table_, &QTableWidget::cellDoubleClicked, this, [this](int row, int) {
            show_tx_detail_dialog(row);
        });

        connect(active_addr_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this](int) { refresh_all(); });
        connect(new_addr_btn, &QPushButton::clicked, this, [this]() { create_new_address(); });
        connect(copy_addr_btn, &QPushButton::clicked, this, [this]() {
            QString a = active_addr_combo_->currentData().toString();
            if (!a.isEmpty()) QApplication::clipboard()->setText(a);
        });
        connect(export_key_btn, &QPushButton::clicked, this, [this]() { export_private_key(); });
        connect(lock_wallet_btn_, &QPushButton::clicked, this, [this]() { toggle_wallet_lock(); });
        update_security_ui();

        tabs_->addTab(page, "Overview");
    }

    void show_tx_detail_dialog(int row) {
        if (row < 0 || row >= static_cast<int>(recent_tx_cache_.size())) return;
        const JsonObject& tx_summary = recent_tx_cache_[static_cast<size_t>(row)];
        std::string dir = tx_summary.at("direction").as_string();
        std::string tx_id = tx_summary.at("tx_id").as_string();
        std::string from_addr = tx_summary.at("from").as_string();
        std::string to_addr = tx_summary.at("to").as_string();
        std::string amt_str = tx_summary.at("amount").as_string();
        int64_t confs = tx_summary.at("confirmations").as_int();
        int64_t height = tx_summary.at("block_height").as_int();

        std::string block_hash = "-";
        std::string date_str = "-";
        std::string fee_str = "-";
        std::string nonce_str = "-";
        std::string script_str = "-";
        std::string raw_json = JsonValue(tx_summary).dump_canonical();

        if (height >= 0) {
            try {
                JsonObject bp;
                bp["height"] = JsonValue(height);
                JsonValue blk_val = rpc_call("getblock", bp);
                const auto& bo = blk_val.as_object();
                block_hash = bo.at("block_hash").as_string();
                int64_t ts = bo.at("timestamp").as_int();
                date_str = QDateTime::fromSecsSinceEpoch(ts).toString("yyyy-MM-dd HH:mm:ss (UTC+local)").toStdString();
                if (dir == "coinbase") {
                    fee_str = "0.00000000 QP (Block Reward)";
                    script_str = "Coinbase";
                    raw_json = blk_val.dump_canonical();
                } else {
                    const auto& btxs = bo.at("txs").as_array();
                    for (const auto& item : btxs) {
                        const auto& bt = item.as_object();
                        if (bt.count("payload") && bt.count("sig")) {
                            P2PTxQKH parsed;
                            try {
                                parsed = P2PTxQKH::from_json(item);
                            } catch (...) {
                                continue;
                            }
                            if (parsed.tx_id() == tx_id) {
                                fee_str = format_qp_amount_str(parsed.fee.to_string()).toStdString();
                                nonce_str = std::to_string(parsed.nonce);
                                script_str = parsed.script + " (Quick Pay Barcode Mutual)";
                                raw_json = JsonValue(parsed.to_rpc_json_object()).dump_canonical();
                                break;
                            }
                        } else if (bt.count("tx_id") && bt.at("tx_id").as_string() == tx_id) {
                            fee_str = format_qp_amount_str(bt.at("fee").as_string()).toStdString();
                            nonce_str = std::to_string(bt.at("nonce").as_int());
                            script_str = bt.at("script").as_string();
                            raw_json = item.dump_canonical();
                            break;
                        }
                    }
                }
            } catch (...) {
            }
        }

        QDialog dlg(this);
        dlg.setWindowTitle("Transaction Details");
        dlg.resize(680, 480);
        auto* vlay = new QVBoxLayout(&dlg);
        auto* form = new QFormLayout();

        auto make_ro_val = [](const QString& text) {
            auto* lbl = new QLabel(text);
            lbl->setTextInteractionFlags(Qt::TextSelectableByMouse | Qt::TextSelectableByKeyboard);
            lbl->setWordWrap(true);
            return lbl;
        };

        QString status_text = (confs > 0)
            ? QString("Confirmed (%1 confirmations, Block #%2)").arg(confs).arg(height)
            : QString("Unconfirmed (In Mempool)");
        QString type_text = QString::fromStdString(dir);
        if (dir == "coinbase") type_text = "Mined (Coinbase Reward)";
        else if (dir == "send") type_text = "Sent";
        else if (dir == "receive") type_text = "Received";

        form->addRow("Status:", make_ro_val(status_text));
        form->addRow("Type:", make_ro_val(type_text));
        form->addRow("Date:", make_ro_val(QString::fromStdString(date_str)));
        form->addRow("From:", make_ro_val(QString::fromStdString(from_addr)));
        form->addRow("To:", make_ro_val(QString::fromStdString(to_addr)));
        form->addRow("Amount:", make_ro_val(format_qp_amount_str(amt_str)));
        form->addRow("Fee:", make_ro_val(QString::fromStdString(fee_str)));
        if (nonce_str != "-") form->addRow("Account Nonce:", make_ro_val(QString::fromStdString(nonce_str)));
        form->addRow("Script:", make_ro_val(QString::fromStdString(script_str)));
        form->addRow("Transaction ID:", make_ro_val(QString::fromStdString(tx_id)));
        form->addRow("Block Hash:", make_ro_val(QString::fromStdString(block_hash)));
        vlay->addLayout(form);

        vlay->addWidget(new QLabel("Raw Transaction JSON:"));
        auto* raw_view = new QPlainTextEdit();
        raw_view->setReadOnly(true);
        raw_view->setPlainText(pretty_json(raw_json));
        vlay->addWidget(raw_view, 1);

        auto* btn_row = new QHBoxLayout();
        auto* copy_tx_btn = new QPushButton("Copy TxID");
        auto* copy_blk_btn = new QPushButton("Copy Block Hash");
        auto* close_btn = new QPushButton("Close");
        btn_row->addWidget(copy_tx_btn);
        btn_row->addWidget(copy_blk_btn);
        btn_row->addStretch(1);
        btn_row->addWidget(close_btn);
        vlay->addLayout(btn_row);

        connect(copy_tx_btn, &QPushButton::clicked, &dlg, [&]() {
            QApplication::clipboard()->setText(QString::fromStdString(tx_id));
        });
        connect(copy_blk_btn, &QPushButton::clicked, &dlg, [&]() {
            if (block_hash != "-") QApplication::clipboard()->setText(QString::fromStdString(block_hash));
        });
        connect(close_btn, &QPushButton::clicked, &dlg, &QDialog::accept);
        dlg.exec();
    }

    void setup_send_tab() {
        auto* page = new QWidget();
        auto* lay = new QVBoxLayout(page);

        auto* cc_box = new QGroupBox("Coin & Account Control");
        auto* cc_form = new QFormLayout(cc_box);
        send_from_combo_ = new QComboBox();
        cc_spendable_lbl_ = new QLabel("0.00000000 QP");
        cc_immature_lbl_ = new QLabel("0.00000000 QP");
        cc_nonce_lbl_ = new QLabel("0");
        auto* nonce_row = new QHBoxLayout();
        cc_manual_nonce_chk_ = new QCheckBox("Override Nonce");
        cc_manual_nonce_edit_ = new QLineEdit();
        cc_manual_nonce_edit_->setPlaceholderText("Auto from chain");
        cc_manual_nonce_edit_->setEnabled(false);
        nonce_row->addWidget(cc_manual_nonce_chk_);
        nonce_row->addWidget(cc_manual_nonce_edit_, 1);

        cc_form->addRow("Source Address:", send_from_combo_);
        cc_form->addRow("Available Spendable:", cc_spendable_lbl_);
        cc_form->addRow("Immature Reward:", cc_immature_lbl_);
        cc_form->addRow("Confirmed Nonce:", cc_nonce_lbl_);
        cc_form->addRow("Nonce Control:", nonce_row);
        lay->addWidget(cc_box);

        auto* pay_box = new QGroupBox("Payment Details");
        auto* form = new QFormLayout(pay_box);
        send_to_edit_ = new QLineEdit();
        send_to_edit_->setPlaceholderText("Recipient QKH address");
        send_amt_edit_ = new QLineEdit();
        send_amt_edit_->setPlaceholderText("10.00000000");

        send_fee_mode_combo_ = new QComboBox();
        send_fee_mode_combo_->addItem("Recommended (by target block time)", QString("auto"));
        send_fee_mode_combo_->addItem("Custom Fee (QP)", QString("custom"));

        send_target_combo_ = new QComboBox();
        send_target_combo_->addItem("Fast (1 block)", 1);
        send_target_combo_->addItem("Normal (3 blocks)", 3);
        send_target_combo_->addItem("Economy (6 blocks)", 6);
        send_target_combo_->addItem("Slow (10 blocks)", 10);

        send_fee_rate_lbl_ = new QLabel("Rate: 100 uQP/byte (min network threshold: 0.00032000 QP)");
        send_fee_edit_ = new QLineEdit("0.00032000");
        send_fee_edit_->setReadOnly(true);

        auto* amt_row = new QHBoxLayout();
        auto* max_btn = new QPushButton("Use Max");
        amt_row->addWidget(send_amt_edit_, 1);
        amt_row->addWidget(max_btn);

        auto* fee_row = new QHBoxLayout();
        auto* est_btn = new QPushButton("Update Estimate");
        fee_row->addWidget(send_fee_edit_, 1);
        fee_row->addWidget(est_btn);

        send_deduct_fee_chk_ = new QCheckBox("Deduct fee from amount (pay fee from available coin balance)");
        send_deduct_fee_chk_->setChecked(true);

        auto* send_btn = new QPushButton("Sign & Broadcast Payment");

        send_amt_form_lbl_ = new QLabel("Amount (" + main_unit_sym() + "):");
        send_fee_form_lbl_ = new QLabel("Fee (" + main_unit_sym() + "):");
        form->addRow("Pay To:", send_to_edit_);
        form->addRow(send_amt_form_lbl_, amt_row);
        form->addRow("Fee Mode:", send_fee_mode_combo_);
        form->addRow("Confirmation Target:", send_target_combo_);
        form->addRow("Fee Rate (fee/byte):", send_fee_rate_lbl_);
        form->addRow(send_fee_form_lbl_, fee_row);
        form->addRow("", send_deduct_fee_chk_);
        form->addRow("", send_btn);
        lay->addWidget(pay_box);
        lay->addStretch(1);

        auto refresh_fee_estimate = [this]() {
            try {
                int target_blocks = send_target_combo_->currentData().toInt();
                std::string from_addr = send_from_combo_->currentData().toString().toStdString();
                const GuiWalletEntry* e = find_wallet_entry(from_addr);
                int est_weight = (e && is_pq_pubkey_hex(e->pubkey_hex)) ? 5000 : 320;
                JsonObject p;
                p["blocks"] = JsonValue(target_blocks);
                p["weight"] = JsonValue(est_weight);
                JsonValue r = rpc_call("estimatefee", p);
                const auto& ro = r.as_object();
                std::string est = ro.at("estimated_fee").as_string();
                std::string fpw = ro.at("fee_per_weight").as_string();
                int64_t fpw_uqp = Decimal::parse(fpw).raw();

                int64_t min_fpw = 100;
                try {
                    min_fpw = rpc_call("getnetworkinfo").as_object().at("min_fee_per_weight").as_int();
                } catch (...) {}
                Decimal min_total = Decimal::from_raw(min_fpw * est_weight);

                send_fee_rate_lbl_->setText(QString::fromStdString(
                    "Rate: " + std::to_string(fpw_uqp) + " " + sub_unit_sym().toStdString() + "/byte | Min threshold: " +
                    min_total.to_string() + " " + main_unit_sym().toStdString()));
                if (send_fee_mode_combo_->currentData().toString() == "auto") {
                    send_fee_edit_->setText(QString::fromStdString(est));
                }
            } catch (const std::exception& e) {
                QMessageBox::warning(this, "Fee Estimate", e.what());
            }
        };

        connect(send_fee_mode_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, refresh_fee_estimate](int) {
            bool is_custom = (send_fee_mode_combo_->currentData().toString() == "custom");
            send_target_combo_->setEnabled(!is_custom);
            send_fee_edit_->setReadOnly(!is_custom);
            if (!is_custom) refresh_fee_estimate();
        });
        connect(send_target_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [refresh_fee_estimate](int) {
            refresh_fee_estimate();
        });
        connect(cc_manual_nonce_chk_, &QCheckBox::toggled, this, [this](bool on) {
            cc_manual_nonce_edit_->setEnabled(on);
        });
        connect(send_from_combo_, QOverload<int>::of(&QComboBox::currentIndexChanged), this, [this, refresh_fee_estimate](int) {
            update_coin_control_info();
            refresh_fee_estimate();
        });
        connect(max_btn, &QPushButton::clicked, this, [this]() {
            try {
                std::string from_addr = send_from_combo_->currentData().toString().toStdString();
                if (from_addr.empty()) return;
                JsonObject bp;
                bp["address"] = JsonValue(from_addr);
                Decimal bal = Decimal::parse(rpc_call("getbalance", bp).as_object().at("balance").as_string());
                Decimal fee = Decimal::parse(send_fee_edit_->text().trimmed().toStdString());
                if (bal <= fee) throw std::runtime_error("Spendable balance does not cover fee");
                Decimal fill_amt = send_deduct_fee_chk_->isChecked() ? bal : (bal - fee);
                send_amt_edit_->setText(QString::fromStdString(fill_amt.to_string()));
            } catch (const std::exception& e) {
                QMessageBox::warning(this, "Coin Control", e.what());
            }
        });

        connect(est_btn, &QPushButton::clicked, this, [refresh_fee_estimate]() {
            refresh_fee_estimate();
        });

        connect(send_btn, &QPushButton::clicked, this, [this]() {
            try {
                if (!ensure_wallet_unlocked()) return;
                std::string from_addr = send_from_combo_->currentData().toString().toStdString();
                const GuiWalletEntry* e = find_wallet_entry(from_addr);
                if (!e) throw std::runtime_error("Select a sender address in your wallet");
                std::string to_addr = send_to_edit_->text().trimmed().toStdString();
                if (!is_valid_qkh_address(to_addr)) throw std::runtime_error("Invalid recipient QKH address");

                JsonObject bp;
                bp["address"] = JsonValue(e->address);
                JsonValue bval = rpc_call("getbalance", bp);
                const auto& bo = bval.as_object();
                uint64_t nonce = cc_manual_nonce_chk_->isChecked()
                    ? std::stoull(cc_manual_nonce_edit_->text().trimmed().toStdString())
                    : static_cast<uint64_t>(bo.at("nonce").as_int());
                Decimal spendable = Decimal::parse(bo.at("balance").as_string());

                Decimal entered_amt = Decimal::parse(send_amt_edit_->text().trimmed().toStdString());
                Decimal fee = Decimal::parse(send_fee_edit_->text().trimmed().toStdString());
                if (!entered_amt.is_positive()) throw std::runtime_error("Amount must be > 0");
                if (fee.is_negative()) throw std::runtime_error("Fee cannot be negative");
                bool deduct_fee = send_deduct_fee_chk_->isChecked() ||
                    (entered_amt > fee && entered_amt <= spendable && (entered_amt + fee) > spendable);
                Decimal amt = deduct_fee ? (entered_amt - fee) : entered_amt;
                if (!amt.is_positive()) throw std::runtime_error("Amount must be greater than fee");

                std::vector<uint8_t> priv_bytes = hex_to_bytes(e->privkey_hex);
                if (!gui_verify_priv_matches_pub(priv_bytes, e->pubkey_hex)) {
                    throw std::runtime_error("Legacy pre-Ed25519 wallet address detected. Create a new address in QuickPay Core Wallet v1.1.0 to send.");
                }

                P2PTxQKH tx;
                tx.from = e->address;
                tx.to = to_addr;
                tx.amount = amt;
                tx.fee = fee;
                tx.nonce = nonce;
                tx.script = is_pq_pubkey_hex(e->pubkey_hex) ? "76a91403" : "76a91400";
                tx.pubkey = e->pubkey_hex;
                tx.sign(priv_bytes);

                int64_t min_fpw = 100;
                try {
                    min_fpw = rpc_call("getnetworkinfo").as_object().at("min_fee_per_weight").as_int();
                } catch (...) {}
                Decimal min_required = Decimal::from_raw(min_fpw * static_cast<int64_t>(tx.weight()));
                if (fee < min_required) {
                    throw std::runtime_error("Fee " + fee.to_string() + " " + main_unit_sym().toStdString() +
                                             " is below minimum network threshold " + min_required.to_string() + " " +
                                             main_unit_sym().toStdString() + " (" + std::to_string(min_fpw) + " " +
                                             sub_unit_sym().toStdString() + "/byte)");
                }

                Decimal total_debit = amt + fee;
                if (spendable < total_debit) {
                    throw std::runtime_error("Insufficient spendable balance (" + spendable.to_string() + " QP < " + total_debit.to_string() + " QP)");
                }

                QString summary = QString::fromStdString(
                    "Confirm QuickPay Transaction:\n\n"
                    "From: " + e->address + "\n"
                    "To: " + to_addr + "\n"
                    "Amount: " + amt.to_string() + " QP\n"
                    "Fee: " + fee.to_string() + " QP\n"
                    "Total Debit: " + total_debit.to_string() + " QP\n"
                    "Nonce: " + std::to_string(nonce));
                if (QMessageBox::question(this, "Confirm Send", summary, QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
                    return;
                }

                JsonObject sp;
                sp["tx"] = JsonValue(tx.to_json_object());
                JsonValue res = rpc_call("sendrawtransaction", sp);
                std::string txid = res.as_object().at("tx_id").as_string();
                QMessageBox::information(this, "Transaction Sent", QString::fromStdString("Broadcasted TxID:\n" + txid));
                refresh_all();
            } catch (const std::exception& ex) {
                QMessageBox::critical(this, "Send Error", ex.what());
            }
        });

        tabs_->addTab(page, "Send");
    }

    void setup_barcode_tab() {
        auto* page = new QWidget();
        auto* split = new QSplitter(Qt::Horizontal, page);
        auto* outer = new QVBoxLayout(page);
        outer->addWidget(split);

        auto* left_box = new QGroupBox("Create Quick Pay Barcode (Payer)");
        auto* left_lay = new QVBoxLayout(left_box);
        auto* lf = new QFormLayout();
        qr_from_combo_ = new QComboBox();
        qr_to_edit_ = new QLineEdit();
        qr_to_edit_->setPlaceholderText("Recipient QKH address");
        qr_amt_edit_ = new QLineEdit();
        qr_amt_edit_->setPlaceholderText("Amount (e.g. 5.00000000)");
        qr_fee_edit_ = new QLineEdit();
        qr_fee_edit_->setPlaceholderText("Auto 1-block fee");
        qr_fee_edit_->setReadOnly(true);
        qr_fee_edit_->setEnabled(false);
        qr_deduct_fee_chk_ = new QCheckBox("Deduct fee from amount");
        qr_deduct_fee_chk_->setChecked(true);
        lf->addRow("Payer:", qr_from_combo_);
        lf->addRow("Recipient:", qr_to_edit_);
        lf->addRow("Amount:", qr_amt_edit_);
        lf->addRow("Fee (Auto 1-block):", qr_fee_edit_);
        lf->addRow("", qr_deduct_fee_chk_);
        left_lay->addLayout(lf);

        auto* gen_row = new QHBoxLayout();
        auto* save_qr_btn = new QPushButton("Save (.bmp)");
        auto* copy_qr_btn = new QPushButton("Copy QPQR");
        auto* clear_qr_btn = new QPushButton("Clear");
        gen_row->addWidget(save_qr_btn);
        gen_row->addWidget(copy_qr_btn);
        gen_row->addWidget(clear_qr_btn);
        left_lay->addLayout(gen_row);

        qr_image_lbl_ = new QLabel("Quick Pay Barcode Preview");
        qr_image_lbl_->setAlignment(Qt::AlignCenter);
        qr_image_lbl_->setWordWrap(true);
        qr_image_lbl_->setMinimumSize(220, 220);
        left_lay->addWidget(qr_image_lbl_);

        qr_payload_out_ = new QPlainTextEdit();
        qr_payload_out_->setReadOnly(true);
        qr_payload_out_->setMaximumHeight(80);
        left_lay->addWidget(qr_payload_out_);

        auto* right_box = new QGroupBox("Accept Quick Pay Barcode (Recipient)");
        auto* right_lay = new QVBoxLayout(right_box);
        qr_scan_input_ = new QPlainTextEdit();
        qr_scan_input_->setPlaceholderText("Paste QPQR1 / QPQR-R payload or open a Quick Pay Barcode .bmp file");
        qr_scan_input_->setMaximumHeight(100);
        right_lay->addWidget(qr_scan_input_);

        auto* scan_row = new QHBoxLayout();
        auto* open_bmp_btn = new QPushButton("Open Barcode (.bmp)");
        auto* inspect_btn = new QPushButton("Verify Signature");
        scan_row->addWidget(open_bmp_btn);
        scan_row->addWidget(inspect_btn);
        right_lay->addLayout(scan_row);

        qr_verify_lbl_ = new QLabel("Status: Waiting for QPQR1 / QPQR-R payload");
        qr_verify_lbl_->setWordWrap(true);
        right_lay->addWidget(qr_verify_lbl_);

        auto* acc_form = new QFormLayout();
        qr_accept_combo_ = new QComboBox();
        acc_form->addRow("Recipient Wallet:", qr_accept_combo_);
        right_lay->addLayout(acc_form);

        auto* accept_btn = new QPushButton("Counter-Sign & Broadcast Payment");
        right_lay->addWidget(accept_btn);
        right_lay->addStretch(1);

        split->addWidget(left_box);
        split->addWidget(right_box);

        auto clear_barcode_preview = [this]() {
            last_qr_matrix_ = QrMatrix{};
            last_qr_payload_.clear();
            qr_image_lbl_->setPixmap(QPixmap());
            qr_image_lbl_->setText("Quick Pay Barcode Preview");
            qr_payload_out_->clear();
        };

        auto auto_generate_barcode = [this, clear_barcode_preview]() {
            std::string from_addr = qr_from_combo_->currentData().toString().toStdString();
            const GuiWalletEntry* e = find_wallet_entry(from_addr);
            std::string to_addr = qr_to_edit_->text().trimmed().toStdString();
            std::string amt_str = qr_amt_edit_->text().trimmed().toStdString();
            if (to_addr.empty() || amt_str.empty()) {
                ++qr_gen_seq_;
                clear_barcode_preview();
                return;
            }
            if (wallet_locked_) {
                ++qr_gen_seq_;
                clear_barcode_preview();
                qr_image_lbl_->setText("Wallet is locked.\nUnlock wallet (Settings -> Unlock) to generate Quick Pay Barcode.");
                return;
            }
            if (!e) {
                ++qr_gen_seq_;
                clear_barcode_preview();
                qr_image_lbl_->setText("Select a Payer wallet address.");
                return;
            }
            if (!is_valid_qkh_address(to_addr)) {
                ++qr_gen_seq_;
                clear_barcode_preview();
                qr_image_lbl_->setText("Invalid Recipient QKH address.");
                return;
            }
            Decimal amt;
            std::vector<uint8_t> priv_bytes;
            try {
                amt = Decimal::parse(amt_str);
                if (amt.raw() <= 0) {
                    ++qr_gen_seq_;
                    clear_barcode_preview();
                    qr_image_lbl_->setText("Amount must be greater than 0.");
                    return;
                }
                priv_bytes = hex_to_bytes(e->privkey_hex);
                if (priv_bytes.size() != 32) {
                    ++qr_gen_seq_;
                    clear_barcode_preview();
                    qr_image_lbl_->setText("Selected Payer key is not a valid 32-byte private key.");
                    return;
                }
            } catch (const std::exception& ex) {
                ++qr_gen_seq_;
                clear_barcode_preview();
                qr_image_lbl_->setText(QString::fromStdString(std::string("Barcode Error:\n") + ex.what()));
                return;
            }

            const uint64_t seq = ++qr_gen_seq_;
            const std::string host = host_edit_->text().trimmed().toStdString();
            const uint16_t port = static_cast<uint16_t>(port_edit_->text().toUInt());
            const std::string token = token_edit_->text().toStdString();
            const std::string from_a = e->address;
            const std::string pub_hex = e->pubkey_hex;
            const bool deduct = qr_deduct_fee_chk_->isChecked();
            const std::string m_sym = main_unit_sym().toStdString();
            qr_image_lbl_->setPixmap(QPixmap());
            qr_image_lbl_->setText("Generating Quick Pay Barcode...");

            std::thread([this, seq, host, port, token, from_a, to_addr, pub_hex, priv_bytes = std::move(priv_bytes),
                         amt, deduct, m_sym, clear_barcode_preview]() mutable {
                struct QrResult {
                    bool ok = false;
                    std::string err;
                    std::string auto_fee;
                    std::string payload;
                    QrMatrix matrix;
                };
                QrResult res;
                try {
                    auto bg_call = [&](const std::string& m, const JsonObject& p) -> JsonValue {
                        JsonValue resp = RpcClient::call(host, port, m, p, token);
                        const auto& obj = resp.as_object();
                        if (!obj.at("error").is_null()) {
                            throw std::runtime_error(obj.at("error").dump_canonical());
                        }
                        return obj.at("result");
                    };

                    JsonObject ep;
                    ep["blocks"] = JsonValue(1);
                    ep["weight"] = JsonValue(is_pq_pubkey_hex(pub_hex) ? 9800 : 380);
                    JsonValue er = bg_call("estimatefee", ep);
                    res.auto_fee = er.as_object().at("estimated_fee").as_string();
                    Decimal fee = Decimal::parse(res.auto_fee);
                    if (deduct) {
                        amt = amt - fee;
                        if (!amt.is_positive()) {
                            throw std::runtime_error("Amount must exceed auto 1-block fee (" + res.auto_fee + " " + m_sym + ").");
                        }
                    }

                    JsonObject bp;
                    bp["address"] = JsonValue(from_a);
                    JsonValue br = bg_call("getbalance", bp);
                    uint64_t nonce = static_cast<uint64_t>(br.as_object().at("nonce").as_int());

                    P2PTxQKH tx;
                    tx.from = from_a;
                    tx.to = to_addr;
                    tx.amount = amt;
                    tx.fee = fee;
                    tx.nonce = nonce;
                    tx.script = P2PTxQKH::QR_MUTUAL_SCRIPT;
                    tx.pubkey = pub_hex;
                    tx.sign(priv_bytes);

                    res.payload = tx.to_qr_payload();
                    std::string barcode_payload = tx.to_qr_barcode_string();
                    res.matrix = encode_qr_byte_mode(barcode_payload);
                    res.ok = true;
                } catch (const std::exception& ex) {
                    res.err = ex.what();
                } catch (...) {
                    res.err = "Failed to generate barcode";
                }

                if (shutting_down_.load() || seq != qr_gen_seq_.load()) return;

                QMetaObject::invokeMethod(this, [this, seq, res = std::move(res), clear_barcode_preview]() {
                    if (shutting_down_.load() || seq != qr_gen_seq_.load()) return;
                    if (!res.auto_fee.empty()) {
                        qr_fee_edit_->setText(QString::fromStdString(res.auto_fee));
                    }
                    if (!res.ok) {
                        clear_barcode_preview();
                        qr_image_lbl_->setText(QString::fromStdString(res.err));
                        return;
                    }
                    last_qr_payload_ = QString::fromStdString(res.payload);
                    qr_payload_out_->setPlainText(last_qr_payload_);
                    last_qr_matrix_ = res.matrix;
                    qr_image_lbl_->setPixmap(qr_matrix_to_pixmap(last_qr_matrix_, 240));
                }, Qt::QueuedConnection);
            }).detach();
        };

        auto* qr_debounce = new QTimer(this);
        qr_debounce->setSingleShot(true);
        qr_debounce->setInterval(400);
        connect(qr_debounce, &QTimer::timeout, this, [auto_generate_barcode]() {
            auto_generate_barcode();
        });

        connect(qr_from_combo_, &QComboBox::currentIndexChanged, this, [auto_generate_barcode](int) {
            auto_generate_barcode();
        });
        connect(qr_deduct_fee_chk_, &QCheckBox::toggled, this, [auto_generate_barcode](bool) {
            auto_generate_barcode();
        });
        connect(qr_to_edit_, &QLineEdit::textChanged, this, [qr_debounce](const QString&) {
            qr_debounce->start();
        });
        connect(qr_amt_edit_, &QLineEdit::textChanged, this, [qr_debounce](const QString&) {
            qr_debounce->start();
        });
        connect(clear_qr_btn, &QPushButton::clicked, this, [this, clear_barcode_preview]() {
            qr_to_edit_->clear();
            qr_amt_edit_->clear();
            clear_barcode_preview();
        });

        connect(save_qr_btn, &QPushButton::clicked, this, [this]() {
            if (last_qr_matrix_.size == 0) return;
            QString fp = QFileDialog::getSaveFileName(this, "Save Quick Pay Barcode", "quickpay_barcode.bmp", "BMP Image (*.bmp)");
            if (fp.isEmpty()) return;
            try {
                save_qr_bmp(last_qr_matrix_, fp.toStdString(), 6, 4);
            } catch (const std::exception& ex) {
                QMessageBox::critical(this, "Save Error", ex.what());
            }
        });

        connect(copy_qr_btn, &QPushButton::clicked, this, [this]() {
            if (!last_qr_payload_.isEmpty()) QApplication::clipboard()->setText(last_qr_payload_);
        });

        connect(open_bmp_btn, &QPushButton::clicked, this, [this]() {
            QString fp = QFileDialog::getOpenFileName(this, "Open Quick Pay Barcode", "", "BMP Image (*.bmp)");
            if (fp.isEmpty()) return;
            try {
                std::string payload = decode_qr_from_bmp(fp.toStdString());
                qr_scan_input_->setPlainText(QString::fromStdString(payload));
            } catch (const std::exception& ex) {
                QMessageBox::critical(this, "Decode Barcode Error", ex.what());
            }
        });

        connect(inspect_btn, &QPushButton::clicked, this, [this]() {
            try {
                P2PTxQKH tx = P2PTxQKH::from_qr_payload(qr_scan_input_->toPlainText().trimmed().toStdString());
                bool pub_ok = false;
                try {
                    pub_ok = (derive_qkh_address(hex_to_bytes(tx.pubkey)) == tx.from);
                } catch (...) {
                    pub_ok = false;
                }
                const bool payer_pq = is_pq_pubkey_hex(tx.pubkey);
                const size_t payer_sig_len = payer_pq ? QuantumHashSignatureScheme::SIG_HEX_LEN : 128;
                const bool sig_ok = (tx.is_qr_mutual() && tx.sig.size() > payer_sig_len)
                    ? tx.verify_signature()
                    : (payer_pq
                        ? quantum_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig)
                        : default_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig));
                bool ok = pub_ok && sig_ok;
                QString info = QString::fromStdString(
                    "Payer Digital Signature: " + std::string(ok ? "VALID" : "INVALID") + "\n" +
                    "TxID: " + tx.tx_id() + "\n" +
                    "Payer: " + tx.from + "\n" +
                    "Recipient: " + tx.to + "\n" +
                    "Amount: " + tx.amount.to_string() + " QP\n" +
                    "Fee: " + tx.fee.to_string() + " QP\n" +
                    "Nonce: " + std::to_string(tx.nonce));
                qr_verify_lbl_->setText(info);
            } catch (const std::exception& ex) {
                qr_verify_lbl_->setText(QString("Error: ") + ex.what());
            }
        });

        connect(accept_btn, &QPushButton::clicked, this, [this]() {
            try {
                if (!ensure_wallet_unlocked()) return;
                std::string rec_addr = qr_accept_combo_->currentData().toString().toStdString();
                const GuiWalletEntry* rec = find_wallet_entry(rec_addr);
                if (!rec) throw std::runtime_error("Select Recipient's address in your wallet");
                std::vector<uint8_t> rec_priv = hex_to_bytes(rec->privkey_hex);
                if (!gui_verify_priv_matches_pub(rec_priv, rec->pubkey_hex)) {
                    throw std::runtime_error("Selected Recipient address uses legacy pre-Ed25519 key format. Generate a new Recipient address first.");
                }
                P2PTxQKH tx = P2PTxQKH::from_qr_payload(qr_scan_input_->toPlainText().trimmed().toStdString());
                const bool payer_sig_ok = is_pq_pubkey_hex(tx.pubkey)
                    ? quantum_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig)
                    : default_signature_scheme().verify(tx.pubkey, tx.signing_payload_bytes(), tx.sig);
                if (derive_qkh_address(hex_to_bytes(tx.pubkey)) != tx.from || !payer_sig_ok) {
                    throw std::runtime_error("Payer signature in Quick Pay Barcode is invalid");
                }
                if (tx.to != rec->address) {
                    throw std::runtime_error("Quick Pay Barcode Recipient (" + tx.to + ") does not match selected wallet address (" + rec->address + ")");
                }
                tx.counter_sign_recipient(rec_priv, rec->pubkey_hex);
                JsonObject sp;
                sp["tx"] = JsonValue(tx.to_json_object());
                JsonValue res = rpc_call("sendrawtransaction", sp);
                std::string txid = res.as_object().at("tx_id").as_string();
                QMessageBox::information(this, "Quick Pay Barcode Accepted", QString::fromStdString("Counter-signed & broadcasted:\n" + txid));
                refresh_all();
            } catch (const std::exception& ex) {
                QMessageBox::critical(this, "Quick Pay Barcode Accept Error", ex.what());
            }
        });

        tabs_->addTab(page, "Quick Pay Barcode");
    }

    void setup_explorer_tab() {
        auto* page = new QWidget();
        auto* lay = new QVBoxLayout(page);

        auto* row = new QHBoxLayout();
        explorer_query_edit_ = new QLineEdit();
        explorer_query_edit_->setPlaceholderText("Enter Tx Hash (64 hex), Block Height/Hash, or QKH Address");
        auto* search_btn = new QPushButton("Lookup");
        row->addWidget(explorer_query_edit_, 1);
        row->addWidget(search_btn);
        lay->addLayout(row);

        explorer_out_ = new QPlainTextEdit();
        explorer_out_->setReadOnly(true);
        explorer_out_->setFont(QFont("Consolas", 10));
        lay->addWidget(explorer_out_, 1);

        auto do_lookup = [this]() {
            std::string q = explorer_query_edit_->text().trimmed().toStdString();
            if (q.empty()) return;
            try {
                if (is_valid_qkh_address(q)) {
                    JsonObject p;
                    p["address"] = JsonValue(q);
                    p["limit"] = JsonValue(100);
                    explorer_out_->setPlainText(pretty_json(rpc_call("getaddresstxs", p).dump_canonical()));
                    return;
                }
                if (q.size() == 64) {
                    try {
                        JsonObject p;
                        p["tx_id"] = JsonValue(q);
                        explorer_out_->setPlainText(pretty_json(rpc_call("gettx", p).dump_canonical()));
                        return;
                    } catch (...) {
                        JsonObject p;
                        p["hash"] = JsonValue(q);
                        explorer_out_->setPlainText(pretty_json(rpc_call("getblock", p).dump_canonical()));
                        return;
                    }
                }
                JsonObject p;
                p["height"] = JsonValue(static_cast<uint64_t>(std::stoull(q)));
                explorer_out_->setPlainText(pretty_json(rpc_call("getblock", p).dump_canonical()));
            } catch (const std::exception& ex) {
                explorer_out_->setPlainText(QString("Lookup error: ") + ex.what());
            }
        };
        connect(search_btn, &QPushButton::clicked, this, do_lookup);
        connect(explorer_query_edit_, &QLineEdit::returnPressed, this, do_lookup);

        tabs_->addTab(page, "Explorer");
    }

    void setup_console_tab() {
        auto* page = new QWidget();
        auto* lay = new QVBoxLayout(page);

        auto* ctrl_row = new QHBoxLayout();
        auto* clear_btn = new QPushButton("Clear");
        auto* zoom_out_btn = new QPushButton("-");
        zoom_out_btn->setMaximumWidth(34);
        auto* zoom_in_btn = new QPushButton("+");
        zoom_in_btn->setMaximumWidth(34);
        ctrl_row->addWidget(new QLabel("QuickPay Debug Console"));
        ctrl_row->addStretch(1);
        ctrl_row->addWidget(zoom_out_btn);
        ctrl_row->addWidget(zoom_in_btn);
        ctrl_row->addWidget(clear_btn);
        lay->addLayout(ctrl_row);

        console_out_ = new QPlainTextEdit();
        console_out_->setReadOnly(true);
        console_out_->setFont(QFont("Consolas", console_font_pt_));
        lay->addWidget(console_out_, 1);

        auto* cmd_row = new QHBoxLayout();
        console_input_ = new QLineEdit();
        console_input_->setPlaceholderText("Enter RPC command (type 'help' for list)");
        auto* run_btn = new QPushButton("Run");
        cmd_row->addWidget(console_input_, 1);
        cmd_row->addWidget(run_btn);
        lay->addLayout(cmd_row);

        connect(clear_btn, &QPushButton::clicked, this, [this]() { console_out_->clear(); });
        connect(zoom_in_btn, &QPushButton::clicked, this, [this]() {
            console_font_pt_ = std::min(22, console_font_pt_ + 1);
            console_out_->setFont(QFont("Consolas", console_font_pt_));
        });
        connect(zoom_out_btn, &QPushButton::clicked, this, [this]() {
            console_font_pt_ = std::max(7, console_font_pt_ - 1);
            console_out_->setFont(QFont("Consolas", console_font_pt_));
        });

        auto exec_console = [this]() {
            std::istringstream iss(console_input_->text().trimmed().toStdString());
            std::string m;
            if (!(iss >> m)) return;
            std::string arg1;
            std::string arg2;
            iss >> arg1 >> arg2;
            if (m == "clear") {
                console_out_->clear();
                console_input_->clear();
                return;
            }
            if (m == "help") {
                console_out_->appendPlainText(
                    "Commands:\n"
                    "  getblockchaininfo | getnetworkinfo | getmempoolinfo | getpeerinfo\n"
                    "  getblock <height|hash>\n"
                    "  gettx <tx_id> | gettransaction <tx_id>\n"
                    "  getbalance <qkh_address> | getaddresstxs <qkh_address> [limit]\n"
                    "  estimatefee [blocks] [weight]\n"
                    "  clear | help\n");
                console_input_->clear();
                return;
            }
            JsonObject p;
            try {
                if (m == "getblock") {
                    if (arg1.size() == 64) p["hash"] = JsonValue(arg1);
                    else p["height"] = JsonValue(static_cast<uint64_t>(std::stoull(arg1)));
                } else if (m == "getbalance") {
                    p["address"] = JsonValue(arg1);
                } else if (m == "getaddresstxs") {
                    p["address"] = JsonValue(arg1);
                    if (!arg2.empty()) p["limit"] = JsonValue(std::stoi(arg2));
                } else if (m == "gettx" || m == "gettransaction") {
                    p["tx_id"] = JsonValue(arg1);
                } else if (m == "estimatefee") {
                    if (!arg1.empty()) p["blocks"] = JsonValue(std::stoi(arg1));
                    if (!arg2.empty()) p["weight"] = JsonValue(std::stoi(arg2));
                }
                JsonValue r = rpc_call(m, p);
                console_out_->appendPlainText("> " + QString::fromStdString(m) + "\n" + pretty_json(r.dump_canonical()) + "\n");
                console_input_->clear();
            } catch (const std::exception& ex) {
                console_out_->appendPlainText(QString::fromStdString("> " + m + "\nError: " + ex.what() + "\n"));
            }
        };
        connect(run_btn, &QPushButton::clicked, this, exec_console);
        connect(console_input_, &QLineEdit::returnPressed, this, exec_console);

        tabs_->addTab(page, "Console");
    }

    void refresh_all() {
        if (shutting_down_.load() || refresh_in_flight_.exchange(true)) {
            return;
        }
        const std::string host = host_edit_->text().trimmed().toStdString();
        const uint16_t port = static_cast<uint16_t>(port_edit_->text().toUInt());
        const std::string token = token_edit_->text().toStdString();
        const bool is_embedded = (embedded_node_ != nullptr);
        const std::string active_addr = active_addr_combo_->currentData().toString().toStdString();
        const std::string send_from_addr = send_from_combo_->currentData().toString().toStdString();
        const std::string qr_from_addr = qr_from_combo_->currentData().toString().toStdString();
        const bool need_qr_fee = !qr_to_edit_->text().trimmed().isEmpty() || !qr_amt_edit_->text().trimmed().isEmpty();
        const GuiWalletEntry* qr_entry = find_wallet_entry(qr_from_addr);
        const int qr_weight = (qr_entry && is_pq_pubkey_hex(qr_entry->pubkey_hex)) ? 9800 : 380;
        const bool nw_visible = (node_win_ && node_win_->isVisible());

        std::vector<std::string> wallet_addrs;
        wallet_addrs.reserve(wallet_entries_.size());
        for (const auto& e : wallet_entries_) {
            wallet_addrs.push_back(e.address);
        }

        const int64_t prev_h = last_ui_height_;
        const int64_t prev_mp = last_ui_mempool_;
        const std::string prev_addr = last_ui_active_addr_;
        const std::string cur_net = net_combo_->currentData().toString().toStdString();
        const std::string prev_net = last_ui_net_;
        const QString cur_unit = opt_unit_;
        const QString prev_unit = last_ui_unit_;

        std::thread([this, host, port, token, is_embedded, active_addr, send_from_addr,
                     need_qr_fee, qr_weight, nw_visible, wallet_addrs = std::move(wallet_addrs),
                     prev_h, prev_mp, prev_addr, cur_net, prev_net, cur_unit, prev_unit]() {
            auto bg_call = [&](const std::string& m, const JsonObject& p = {}) -> JsonValue {
                JsonValue resp = RpcClient::call(host, port, m, p, token);
                const auto& obj = resp.as_object();
                if (!obj.at("error").is_null()) {
                    throw std::runtime_error(obj.at("error").dump_canonical());
                }
                return obj.at("result");
            };

            struct Snapshot {
                bool ok = false;
                std::string err;
                JsonObject chain_info;
                std::string qr_fee;
                Decimal total_wallet;
                bool has_active = false;
                bool txs_updated = false;
                std::string active_bal;
                std::string active_imm;
                int64_t active_nonce = 0;
                std::vector<JsonObject> txs;
                bool has_cc = false;
                std::string cc_bal;
                std::string cc_imm;
                int64_t cc_nonce = 0;
                bool has_nw = false;
                JsonObject net_info;
                JsonArray peers;
            };

            Snapshot snap;
            try {
                snap.chain_info = bg_call("getblockchaininfo").as_object();
                const int64_t new_h = snap.chain_info.at("height").as_int();
                const int64_t new_mp = snap.chain_info.at("mempool_size").as_int();

                if (need_qr_fee) {
                    try {
                        JsonObject ep;
                        ep["blocks"] = JsonValue(1);
                        ep["weight"] = JsonValue(qr_weight);
                        snap.qr_fee = bg_call("estimatefee", ep).as_object().at("estimated_fee").as_string();
                    } catch (...) {}
                }

                for (const auto& addr : wallet_addrs) {
                    JsonObject bp;
                    bp["address"] = JsonValue(addr);
                    JsonValue br = bg_call("getbalance", bp);
                    snap.total_wallet += Decimal::parse(br.as_object().at("balance").as_string());
                }

                if (!active_addr.empty()) {
                    snap.has_active = true;
                    const bool need_txs = (new_h != prev_h) || (new_mp != prev_mp) ||
                                          (active_addr != prev_addr) || (cur_net != prev_net) || (cur_unit != prev_unit);
                    if (need_txs) {
                        JsonObject ap;
                        ap["address"] = JsonValue(active_addr);
                        ap["limit"] = JsonValue(50);
                        JsonValue ar = bg_call("getaddresstxs", ap);
                        const auto& ao = ar.as_object();
                        snap.active_bal = ao.at("balance").as_string();
                        snap.active_imm = ao.at("immature_balance").as_string();
                        snap.active_nonce = ao.at("nonce").as_int();
                        const auto& arr = ao.at("transactions").as_array();
                        snap.txs.reserve(arr.size());
                        for (const auto& t : arr) snap.txs.push_back(t.as_object());
                        snap.txs_updated = true;
                    } else {
                        JsonObject bp;
                        bp["address"] = JsonValue(active_addr);
                        JsonValue br = bg_call("getbalance", bp);
                        const auto& bo = br.as_object();
                        snap.active_bal = bo.at("balance").as_string();
                        snap.active_imm = bo.at("immature_balance").as_string();
                        snap.active_nonce = bo.at("nonce").as_int();
                    }
                }

                if (!send_from_addr.empty()) {
                    snap.has_cc = true;
                    JsonObject bp;
                    bp["address"] = JsonValue(send_from_addr);
                    JsonValue br = bg_call("getbalance", bp);
                    const auto& bo = br.as_object();
                    snap.cc_bal = bo.at("balance").as_string();
                    snap.cc_imm = bo.at("immature_balance").as_string();
                    snap.cc_nonce = bo.at("nonce").as_int();
                }

                if (nw_visible) {
                    snap.has_nw = true;
                    snap.net_info = bg_call("getnetworkinfo").as_object();
                    snap.peers = bg_call("getpeerinfo").as_array();
                }
                snap.ok = true;
            } catch (const std::exception& e) {
                snap.err = e.what();
            }

            if (shutting_down_.load()) {
                refresh_in_flight_.store(false);
                return;
            }

            QMetaObject::invokeMethod(this, [this, snap = std::move(snap), is_embedded, active_addr, cur_net, cur_unit]() {
                refresh_in_flight_.store(false);
                if (shutting_down_.load()) return;

                if (!snap.ok) {
                    sync_bar_->setRange(0, 100);
                    sync_bar_->setValue(0);
                    status_label_->setText(QString::fromStdString(std::string("Disconnected: ") + snap.err));
                    return;
                }

                const auto& o = snap.chain_info;
                const std::string node_net = o.at("network").as_string();
                if (node_net != cur_net) {
                    sync_bar_->setRange(0, 100);
                    sync_bar_->setValue(0);
                    status_label_->setText(QString::fromStdString(
                        "Network mismatch (node is " + node_net + ", selected is " + cur_net + ")"));
                    return;
                }
                std::string status =
                    (is_embedded ? "Embedded | " : "RPC | ") +
                    o.at("network").as_string() +
                    " | Height: " + std::to_string(o.at("height").as_int()) +
                    " | Diff: " + o.at("difficulty_prefix").as_string() +
                    " | Peers: " + std::to_string(o.at("peer_count").as_int()) +
                    " | Mempool: " + std::to_string(o.at("mempool_size").as_int());
                bool is_sync = o.at("syncing").as_bool();
                sync_bar_->setRange(0, is_sync ? 0 : 100);
                if (!is_sync) sync_bar_->setValue(100);
                status_label_->setText(QString::fromStdString(status));

                if (!snap.qr_fee.empty()) {
                    qr_fee_edit_->setText(QString::fromStdString(snap.qr_fee));
                }

                cached_total_ = snap.total_wallet;
                total_lbl_->setText(format_qp_amount(cached_total_));

                if (snap.has_active) {
                    try {
                        cached_spendable_ = Decimal::parse(snap.active_bal);
                        cached_immature_ = Decimal::parse(snap.active_imm);
                    } catch (...) {}
                    spendable_lbl_->setText(format_qp_amount(cached_spendable_));
                    immature_lbl_->setText(format_qp_amount(cached_immature_));
                    nonce_lbl_->setText(QString::number(snap.active_nonce));

                    if (snap.txs_updated) {
                        if (cached_pickaxe_icon_.isNull()) {
                            cached_pickaxe_icon_ = create_pickaxe_icon();
                        }
                        recent_tx_cache_ = snap.txs;
                        recent_tx_table_->setUpdatesEnabled(false);
                        recent_tx_table_->setRowCount(static_cast<int>(snap.txs.size()));
                        for (int i = 0; i < static_cast<int>(snap.txs.size()); ++i) {
                            const auto& to = snap.txs[i];
                            std::string dir = to.at("direction").as_string();
                            std::string cp = (dir == "send") ? to.at("to").as_string() : to.at("from").as_string();
                            auto* dir_item = new QTableWidgetItem(QString::fromStdString(dir));
                            if (dir == "coinbase") {
                                dir_item->setIcon(cached_pickaxe_icon_);
                            }
                            recent_tx_table_->setItem(i, 0, dir_item);
                            recent_tx_table_->setItem(i, 1, new QTableWidgetItem(format_qp_amount_str(to.at("amount").as_string())));
                            recent_tx_table_->setItem(i, 2, new QTableWidgetItem(QString::number(to.at("confirmations").as_int())));
                            recent_tx_table_->setItem(i, 3, new QTableWidgetItem(QString::number(to.at("block_height").as_int())));
                            recent_tx_table_->setItem(i, 4, new QTableWidgetItem(QString::fromStdString(cp)));
                            recent_tx_table_->setItem(i, 5, new QTableWidgetItem(QString::fromStdString(to.at("tx_id").as_string())));
                        }
                        recent_tx_table_->setUpdatesEnabled(true);
                    }
                }

                if (snap.has_cc) {
                    try {
                        cached_cc_spendable_ = Decimal::parse(snap.cc_bal);
                        cached_cc_immature_ = Decimal::parse(snap.cc_imm);
                    } catch (...) {}
                    cc_spendable_lbl_->setText(format_qp_amount(cached_cc_spendable_));
                    cc_immature_lbl_->setText(format_qp_amount(cached_cc_immature_));
                    cc_nonce_lbl_->setText(QString::number(snap.cc_nonce));
                }

                last_ui_height_ = o.at("height").as_int();
                last_ui_mempool_ = o.at("mempool_size").as_int();
                last_ui_active_addr_ = active_addr;
                last_ui_net_ = cur_net;
                last_ui_unit_ = cur_unit;

                if (snap.has_nw && node_win_ && node_win_->isVisible()) {
                    const auto& no = snap.net_info;
                    std::string ddir = no.at("data_dir").as_string();
                    nw_client_ver_->setText(QString::fromStdString(no.at("client_version").as_string()));
                    nw_user_agent_->setText(QString::fromStdString(no.at("user_agent").as_string()));
                    nw_data_dir_->setText(QString::fromStdString(ddir.empty() ? "(in-memory)" : ddir));
                    nw_blocks_dir_->setText(QString::fromStdString(ddir.empty() ? "(in-memory)" : (ddir + "/blocks")));
                    int64_t st_ts = o.at("startup_time").as_int();
                    nw_startup_time_->setText(st_ts > 0 ? QDateTime::fromSecsSinceEpoch(st_ts).toString(Qt::ISODate) : "-");

                    nw_conns_->setText(QString::number(o.at("peer_count").as_int()));
                    nw_local_addr_->setText(QString::fromStdString(no.at("listen_addr").as_string() + ":" + std::to_string(no.at("p2p_port").as_int())));
                    nw_height_->setText(QString::number(o.at("height").as_int()));
                    int64_t lb_ts = o.at("last_block_time").as_int();
                    nw_last_blk_time_->setText(lb_ts > 0 ? QDateTime::fromSecsSinceEpoch(lb_ts).toString(Qt::ISODate) : "-");
                    nw_mp_txs_->setText(QString::number(o.at("mempool_size").as_int()));
                    nw_mp_mem_->setText(format_bytes_human(static_cast<uint64_t>(o.at("mempool_bytes").as_int())));
                    nw_bytes_sent_->setText(format_bytes_human(static_cast<uint64_t>(o.at("bytes_sent").as_int())));
                    nw_bytes_recv_->setText(format_bytes_human(static_cast<uint64_t>(o.at("bytes_recv").as_int())));

                    const auto& parr = snap.peers;
                    nw_peers_table_->setRowCount(static_cast<int>(parr.size()));
                    for (int i = 0; i < static_cast<int>(parr.size()); ++i) {
                        const auto& po = parr[i].as_object();
                        nw_peers_table_->setItem(i, 0, new QTableWidgetItem(QString::number(po.at("id").as_int())));
                        nw_peers_table_->setItem(i, 1, new QTableWidgetItem(QString::fromStdString(po.at("endpoint").as_string())));
                        nw_peers_table_->setItem(i, 2, new QTableWidgetItem(QString::number(po.at("height").as_int())));
                        nw_peers_table_->setItem(i, 3, new QTableWidgetItem(QString::number(po.at("ping_ms").as_int())));
                        nw_peers_table_->setItem(i, 4, new QTableWidgetItem(po.at("inbound").as_bool() ? "Inbound" : "Outbound"));
                        nw_peers_table_->setItem(i, 5, new QTableWidgetItem(QString::number(po.at("misbehavior_score").as_int())));
                    }
                }
            }, Qt::QueuedConnection);
        }).detach();
    }
};

int main(int argc, char* argv[]) {
    QApplication app(argc, argv);
    app.setStyle("Fusion");
    QProgressBar* splash_bar = nullptr;
    QLabel* splash_lbl = nullptr;
    QWidget* splash = create_splash_widget(splash_bar, splash_lbl);
    splash->show();
    app.processEvents();

    splash_lbl->setText("Loading wallet keys & settings...");
    splash_bar->setValue(30);
    app.processEvents();

    QuickPayMainWindow win;

    splash_lbl->setText("Initializing QuickPay protocol & peer discovery...");
    splash_bar->setValue(75);
    app.processEvents();

    splash_lbl->setText("Ready");
    splash_bar->setValue(100);
    app.processEvents();

    splash->close();
    delete splash;
    win.show();
    return app.exec();
}
