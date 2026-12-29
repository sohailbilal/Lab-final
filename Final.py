
import sys
import os
import json
import time
import hashlib
import hmac
import secrets
import random
import string
from datetime import datetime

from PyQt5.QtWidgets import *
from PyQt5.QtCore import Qt
from PyQt5.QtGui import QFont

from Crypto.Cipher import AES, DES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes


# ===================== GENERAL UI =====================

LIGHT = """
QWidget { background:#f4f6fb; color:#20283a; font-size:13px; }
QFrame#sidebar { background:#172033; border:0; }
QFrame#sidebar QLabel { color:white; }
QPushButton {
    background:#e5eaf5; color:#20283a; border:0;
    padding:10px; border-radius:8px; text-align:left;
}
QPushButton:hover { background:#d5def0; }
QPushButton#active { background:#6558d3; color:white; }
QPushButton#primary {
    background:#6558d3; color:white; font-weight:bold;
    padding:11px; text-align:center;
}
QPushButton#primary:hover { background:#5144bd; }
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox {
    background:white; color:#20283a; border:1px solid #d5dbea;
    border-radius:7px; padding:8px;
}
QTabWidget::pane { border:1px solid #d5dbea; border-radius:8px; }
QTabBar::tab { background:#e5eaf5; padding:10px 18px; }
QTabBar::tab:selected { background:#6558d3; color:white; }
"""

DARK = """
QWidget { background:#111827; color:#e5e7eb; font-size:13px; }
QFrame#sidebar { background:#080f1d; border:0; }
QFrame#sidebar QLabel { color:white; }
QPushButton {
    background:#273449; color:#e5e7eb; border:0;
    padding:10px; border-radius:8px; text-align:left;
}
QPushButton:hover { background:#35445e; }
QPushButton#active { background:#7868e6; color:white; }
QPushButton#primary {
    background:#7868e6; color:white; font-weight:bold;
    padding:11px; text-align:center;
}
QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox {
    background:#1e293b; color:white; border:1px solid #40506a;
    border-radius:7px; padding:8px;
}
QTabWidget::pane { border:1px solid #40506a; }
QTabBar::tab { background:#273449; padding:10px 18px; }
QTabBar::tab:selected { background:#7868e6; color:white; }
"""


def heading(text):
    label = QLabel(text)
    label.setFont(QFont("Arial", 19, QFont.Bold))
    return label


def make_button(text, callback):
    btn = QPushButton(text)
    btn.setObjectName("primary")
    btn.clicked.connect(callback)
    return btn


def message(parent, text, title="CryptoLab"):
    QMessageBox.information(parent, title, str(text))


def error(parent, text):
    QMessageBox.warning(parent, "Error", str(text))


# ===================== MESSAGE ENCRYPTION =====================

class SecureMessage(QWidget):
    def __init__(self):
        super().__init__()
        self.history = []

        layout = QVBoxLayout(self)
        layout.addWidget(heading("Message Encryption"))

        self.algorithm = QComboBox()
        self.algorithm.addItems([
            "Caesar Cipher", "Vigenere Cipher", "XOR Stream",
            "DES-CBC", "AES-GCM"
        ])

        self.key = QLineEdit()
        self.key.setPlaceholderText("Enter key / shift value")

        self.input = QTextEdit()
        self.input.setPlaceholderText("Enter your message here...")

        self.output = QTextEdit()
        self.output.setReadOnly(True)
        self.output.setPlaceholderText("Result will appear here...")

        self.action = QComboBox()
        self.action.addItems(["Encrypt", "Decrypt"])

        layout.addWidget(QLabel("Algorithm"))
        layout.addWidget(self.algorithm)
        layout.addWidget(QLabel("Key"))
        layout.addWidget(self.key)
        layout.addWidget(QLabel("Operation"))
        layout.addWidget(self.action)
        layout.addWidget(QLabel("Input"))
        layout.addWidget(self.input)

        buttons = QHBoxLayout()
        buttons.addWidget(make_button("Run", self.run))
        buttons.addWidget(make_button("Use Output as Input", self.use_output))
        buttons.addWidget(make_button("Compare", self.compare))
        buttons.addWidget(make_button("Clear", self.clear))
        layout.addLayout(buttons)

        layout.addWidget(QLabel("Output"))
        layout.addWidget(self.output)

        self.history_box = QTextEdit()
        self.history_box.setReadOnly(True)
        self.history_box.setMaximumHeight(90)
        layout.addWidget(QLabel("History"))
        layout.addWidget(self.history_box)

    def caesar(self, text, shift):
        result = ""
        for char in text:
            if char.isalpha():
                base = ord('A') if char.isupper() else ord('a')
                result += chr((ord(char) - base + shift) % 26 + base)
            else:
                result += char
        return result

    def vigenere(self, text, key, decrypt=False):
        if not key.isalpha():
            raise ValueError("Vigenere key must contain letters only.")

        result = ""
        key = key.lower()
        index = 0

        for char in text:
            if char.isalpha():
                base = ord('A') if char.isupper() else ord('a')
                shift = ord(key[index % len(key)]) - ord('a')
                if decrypt:
                    shift = -shift
                result += chr((ord(char) - base + shift) % 26 + base)
                index += 1
            else:
                result += char

        return result

    def run(self):
        try:
            text = self.input.toPlainText()
            key = self.key.text()
            algorithm = self.algorithm.currentText()
            decrypt = self.action.currentText() == "Decrypt"

            if not text:
                raise ValueError("Please enter a message.")

            if algorithm == "Caesar Cipher":
                shift = int(key)
                result = self.caesar(text, -shift if decrypt else shift)

            elif algorithm == "Vigenere Cipher":
                result = self.vigenere(text, key, decrypt)

            elif algorithm == "XOR Stream":
                if not key:
                    raise ValueError("Enter an XOR key.")

                raw = text.encode() if not decrypt else bytes.fromhex(text)
                key_bytes = key.encode()
                data = bytes(
                    b ^ key_bytes[i % len(key_bytes)]
                    for i, b in enumerate(raw)
                )
                result = data.hex() if not decrypt else data.decode()

            elif algorithm == "DES-CBC":
                if len(key) != 8:
                    raise ValueError("DES key must be exactly 8 characters.")

                cipher_key = key.encode()

                if decrypt:
                    raw = bytes.fromhex(text)
                    iv, encrypted = raw[:8], raw[8:]
                    cipher = DES.new(cipher_key, DES.MODE_CBC, iv)
                    result = cipher.decrypt(encrypted).rstrip(b"\0").decode()
                else:
                    iv = get_random_bytes(8)
                    data = text.encode()
                    data += b"\0" * ((8 - len(data) % 8) % 8)
                    cipher = DES.new(cipher_key, DES.MODE_CBC, iv)
                    result = (iv + cipher.encrypt(data)).hex()

            elif algorithm == "AES-GCM":
                if decrypt:
                    raw = bytes.fromhex(text)
                    nonce, tag, encrypted = raw[:16], raw[16:32], raw[32:]
                    cipher = AES.new(key.encode(), AES.MODE_GCM, nonce=nonce)
                    result = cipher.decrypt_and_verify(encrypted, tag).decode()
                else:
                    if len(key.encode()) not in (16, 24, 32):
                        raise ValueError("AES key must be 16, 24, or 32 bytes.")

                    cipher = AES.new(key.encode(), AES.MODE_GCM)
                    encrypted, tag = cipher.encrypt_and_digest(text.encode())
                    result = (cipher.nonce + tag + encrypted).hex()

            self.output.setPlainText(result)
            self.history.append(f"{algorithm} | {self.action.currentText()}")
            self.history_box.setPlainText("\n".join(self.history[-10:]))

        except Exception as e:
            error(self, e)

    def use_output(self):
        self.input.setPlainText(self.output.toPlainText())

    def compare(self):
        original = self.input.toPlainText()
        result = self.output.toPlainText()
        message(self, "Input and output are different."
                if original != result else "Input and output are same.")

    def clear(self):
        self.input.clear()
        self.output.clear()
        self.key.clear()


# ===================== HASHING AND PASSWORDS =====================

class HashTools(QWidget):
    def __init__(self):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.addWidget(heading("Hashing & Password Tools"))

        self.tabs = QTabWidget()
        layout.addWidget(self.tabs)

        # Hash tab
        page = QWidget()
        form = QVBoxLayout(page)

        self.hash_input = QTextEdit()
        self.hash_input.setPlaceholderText("Enter text to hash")

        self.hash_type = QComboBox()
        self.hash_type.addItems([
            "MD5", "SHA-1", "SHA-256", "SHA-512", "HMAC-MD5"
        ])

        self.hash_key = QLineEdit()
        self.hash_key.setPlaceholderText("HMAC key (only for HMAC-MD5)")

        self.hash_output = QTextEdit()
        self.hash_output.setReadOnly(True)

        form.addWidget(QLabel("Hash Algorithm"))
        form.addWidget(self.hash_type)
        form.addWidget(self.hash_input)
        form.addWidget(self.hash_key)
        form.addWidget(make_button("Generate Hash", self.generate_hash))
        form.addWidget(QLabel("Result"))
        form.addWidget(self.hash_output)

        self.tabs.addTab(page, "Hash Generator")

        # Password tab
        page2 = QWidget()
        form2 = QVBoxLayout(page2)

        self.password = QLineEdit()
        self.password.setPlaceholderText("Enter password")
        self.password.setEchoMode(QLineEdit.Password)

        self.password_output = QTextEdit()
        self.password_output.setReadOnly(True)

        form2.addWidget(QLabel("Password"))
        form2.addWidget(self.password)
        form2.addWidget(make_button("Hash Password", self.password_hash))
        form2.addWidget(self.password_output)

        self.tabs.addTab(page2, "Password Hashing")

        # Other tools tab
        page3 = QWidget()
        form3 = QVBoxLayout(page3)

        self.random_length = QSpinBox()
        self.random_length.setRange(4, 128)
        self.random_length.setValue(16)

        self.random_output = QLineEdit()
        self.random_output.setReadOnly(True)

        form3.addWidget(QLabel("Random String Length"))
        form3.addWidget(self.random_length)
        form3.addWidget(make_button("Generate Random String", self.random_string))
        form3.addWidget(self.random_output)
        form3.addWidget(make_button("Birthday Collision Demo", self.birthday_demo))
        form3.addWidget(make_button("SHA-256 Collision Demo", self.collision_demo))

        self.tabs.addTab(page3, "Other Tools")

    def generate_hash(self):
        text = self.hash_input.toPlainText().encode()
        algo = self.hash_type.currentText()

        try:
            if algo == "HMAC-MD5":
                key = self.hash_key.text().encode()
                if not key:
                    raise ValueError("Enter an HMAC key.")
                result = hmac.new(key, text, hashlib.md5).hexdigest()
            else:
                result = hashlib.new(algo.lower().replace("-", ""), text).hexdigest()

            self.hash_output.setPlainText(result)
        except Exception as e:
            error(self, e)

    def password_hash(self):
        password = self.password.text()
        if not password:
            error(self, "Enter a password.")
            return

        salt = secrets.token_bytes(16)
        result = hashlib.pbkdf2_hmac(
            "sha256", password.encode(), salt, 200000
        )
        self.password_output.setPlainText(
            "Salt: " + salt.hex() + "\nHash: " + result.hex()
        )

    def random_string(self):
        chars = string.ascii_letters + string.digits + "!@#$%"
        value = "".join(
            secrets.choice(chars) for _ in range(self.random_length.value())
        )
        self.random_output.setText(value)

    def birthday_demo(self):
        values = set()
        attempts = 0

        while True:
            value = random.randint(1, 365)
            attempts += 1
            if value in values:
                break
            values.add(value)

        message(self, f"Duplicate birthday found after {attempts} attempts.")

    def collision_demo(self):
        first = hashlib.sha256(b"Message A").hexdigest()
        second = hashlib.sha256(b"Message B").hexdigest()
        message(
            self,
            "Message A and B have different SHA-256 hashes.\n\n"
            f"A: {first[:24]}...\nB: {second[:24]}..."
        )


# ===================== RSA =====================

class RSA_Tool(QWidget):
    def __init__(self):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.addWidget(heading("RSA Public Key Encryption"))

        self.key_size = QComboBox()
        self.key_size.addItems(["2048", "3072"])

        self.public_key = QTextEdit()
        self.public_key.setPlaceholderText("Public key will appear here")

        self.private_key = QTextEdit()
        self.private_key.setPlaceholderText("Private key will appear here")

        self.plain = QTextEdit()
        self.plain.setPlaceholderText("Enter a short message")

        self.cipher_text = QTextEdit()
        self.cipher_text.setPlaceholderText("Encrypted message will appear here")

        layout.addWidget(QLabel("Key Size"))
        layout.addWidget(self.key_size)
        layout.addWidget(make_button("Generate RSA Keys", self.generate_keys))
        layout.addWidget(QLabel("Public Key"))
        layout.addWidget(self.public_key)
        layout.addWidget(QLabel("Private Key"))
        layout.addWidget(self.private_key)
        layout.addWidget(QLabel("Message"))
        layout.addWidget(self.plain)
        layout.addWidget(make_button("Encrypt Message", self.encrypt))
        layout.addWidget(QLabel("Cipher Text (Hex)"))
        layout.addWidget(self.cipher_text)
        layout.addWidget(make_button("Decrypt Message", self.decrypt))

    def generate_keys(self):
        try:
            key = RSA.generate(int(self.key_size.currentText()))
            self.private_key.setPlainText(
                key.export_key().decode()
            )
            self.public_key.setPlainText(
                key.publickey().export_key().decode()
            )
            message(self, "RSA keys generated successfully.")
        except Exception as e:
            error(self, e)

    def encrypt(self):
        try:
            public = RSA.import_key(self.public_key.toPlainText())
            cipher = PKCS1_OAEP.new(public)
            encrypted = cipher.encrypt(self.plain.toPlainText().encode())
            self.cipher_text.setPlainText(encrypted.hex())
        except Exception as e:
            error(self, e)

    def decrypt(self):
        try:
            private = RSA.import_key(self.private_key.toPlainText())
            cipher = PKCS1_OAEP.new(private)
            encrypted = bytes.fromhex(self.cipher_text.toPlainText())
            result = cipher.decrypt(encrypted).decode()
            message(self, result, "Decrypted Message")
        except Exception as e:
            error(self, e)


# ===================== DIFFIE-HELLMAN =====================

class DiffieHellman(QWidget):
    def __init__(self):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.addWidget(heading("Diffie-Hellman Key Exchange"))

        self.p = QLineEdit("23")
        self.g = QLineEdit("5")
        self.alice = QLineEdit("6")
        self.bob = QLineEdit("15")

        self.result = QTextEdit()
        self.result.setReadOnly(True)

        for label, widget in [
            ("Prime Number (p)", self.p),
            ("Generator (g)", self.g),
            ("Alice Private Number", self.alice),
            ("Bob Private Number", self.bob)
        ]:
            layout.addWidget(QLabel(label))
            layout.addWidget(widget)

        layout.addWidget(make_button("Calculate Shared Key", self.calculate))
        layout.addWidget(QLabel("Key Exchange Result"))
        layout.addWidget(self.result)

        note = QLabel(
            "Educational demonstration only: these small example values "
            "are not secure for real-world communication."
        )
        note.setWordWrap(True)
        layout.addWidget(note)

    def calculate(self):
        try:
            p = int(self.p.text())
            g = int(self.g.text())
            a = int(self.alice.text())
            b = int(self.bob.text())

            if p <= 2 or g <= 1 or a <= 0 or b <= 0:
                raise ValueError("Use positive values and p > 2.")

            A = pow(g, a, p)
            B = pow(g, b, p)
            key1 = pow(B, a, p)
            key2 = pow(A, b, p)

            self.result.setPlainText(
                f"Prime (p): {p}\n"
                f"Generator (g): {g}\n\n"
                f"Alice Public Key: {A}\n"
                f"Bob Public Key: {B}\n\n"
                f"Alice Shared Key: {key1}\n"
                f"Bob Shared Key: {key2}\n\n"
                f"Keys Match: {'YES' if key1 == key2 else 'NO'}"
            )
        except Exception as e:
            error(self, e)


# ===================== BLOCKCHAIN =====================

class Block:
    def __init__(self, index, data, previous_hash):
        self.index = index
        self.timestamp = time.time()
        self.data = data
        self.previous_hash = previous_hash
        self.nonce = 0
        self.hash = self.calculate_hash()

    def calculate_hash(self):
        content = (
            str(self.index) + str(self.timestamp) + str(self.data)
            + str(self.previous_hash) + str(self.nonce)
        )
        return hashlib.sha256(content.encode()).hexdigest()

    def mine(self, difficulty=3):
        target = "0" * difficulty
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.calculate_hash()


class Blockchain:
    def __init__(self):
        self.chain = [Block(0, "Genesis Block", "0")]

    def add_block(self, data):
        block = Block(len(self.chain), data, self.chain[-1].hash)
        block.mine()
        self.chain.append(block)

    def validate(self):
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            if current.hash != current.calculate_hash():
                return False

            if current.previous_hash != previous.hash:
                return False

        return True

    def display(self):
        return "\n\n".join(
            f"Block: {b.index}\n"
            f"Data: {b.data}\n"
            f"Hash: {b.hash}\n"
            f"Previous: {b.previous_hash}\n"
            f"Nonce: {b.nonce}"
            for b in self.chain
        )


class BlockchainTools(QWidget):
    def __init__(self):
        super().__init__()

        self.blockchain = Blockchain()
        self.reward = 0

        layout = QVBoxLayout(self)
        layout.addWidget(heading("Blockchain Security Lab"))

        self.data = QLineEdit()
        self.data.setPlaceholderText("Enter block data")

        self.output = QTextEdit()
        self.output.setReadOnly(True)

        layout.addWidget(QLabel("Block Data"))
        layout.addWidget(self.data)

        buttons = [
            ("Add Block", self.add_block),
            ("Display Blockchain", self.display),
            ("Validate Chain", self.validate),
            ("Tamper Last Block", self.tamper),
            ("Mining Reward", self.mining_reward),
            ("P2P Sync Demo", self.sync)
        ]

        for text, callback in buttons:
            layout.addWidget(make_button(text, callback))

        layout.addWidget(QLabel("Blockchain Output"))
        layout.addWidget(self.output)

    def add_block(self):
        data = self.data.text().strip()
        if not data:
            error(self, "Enter block data first.")
            return

        self.blockchain.add_block(data)
        self.data.clear()
        message(self, "Block added and mined.")

    def display(self):
        self.output.setPlainText(self.blockchain.display())

    def validate(self):
        result = self.blockchain.validate()
        message(self, "Blockchain is valid." if result else "Blockchain is invalid!")

    def tamper(self):
        if len(self.blockchain.chain) < 2:
            error(self, "Add a block before tampering.")
            return

        self.blockchain.chain[-1].data = "Tampered Data"
        message(self, "Last block data changed. Validate the chain to check it.")

    def mining_reward(self):
        self.reward += 10
        message(self, f"Demo mining reward: 10\nTotal reward: {self.reward}")

    def sync(self):
        copy_chain = list(self.blockchain.chain)
        message(
            self,
            f"P2P Demo: {len(copy_chain)} blocks copied to another node.\n"
            "This is a local demonstration, not a real network."
        )


# ===================== DASHBOARD =====================

class Dashboard(QWidget):
    def __init__(self, navigate):
        super().__init__()

        layout = QVBoxLayout(self)
        layout.setSpacing(18)

        layout.addWidget(heading("Welcome to CryptoLab"))
        intro = QLabel(
            "Explore cryptography, message security, hashing, "
            "public-key algorithms and blockchain concepts."
        )
        intro.setWordWrap(True)
        layout.addWidget(intro)

        cards = [
            ("Message Encryption", "Caesar, Vigenere, XOR, DES and AES", "message"),
            ("Hashing & Passwords", "Hash functions and password hashing", "hash"),
            ("RSA Encryption", "Generate keys and encrypt messages", "rsa"),
            ("Diffie-Hellman", "Demonstrate shared-key exchange", "dh"),
            ("Blockchain Lab", "Blocks, mining and validation", "blockchain")
        ]

        grid = QGridLayout()

        for i, (title, description, page) in enumerate(cards):
            card = QFrame()
            card.setStyleSheet(
                "QFrame { background:rgba(120,104,230,25); "
                "border:1px solid #9b91e8; border-radius:12px; padding:12px; }"
            )
            box = QVBoxLayout(card)

            name = QLabel(title)
            name.setFont(QFont("Arial", 13, QFont.Bold))
            desc = QLabel(description)
            desc.setWordWrap(True)

            btn = make_button("Open Tool", lambda checked=False, p=page: navigate(p))

            box.addWidget(name)
            box.addWidget(desc)
            box.addWidget(btn)
            grid.addWidget(card, i // 2, i % 2)

        layout.addLayout(grid)
        layout.addStretch()


# ===================== MAIN WINDOW =====================

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle("CryptoLab | Security Toolkit")
        self.resize(1250, 780)

        self.dark_mode = False
        self.menu_buttons = {}

        root = QWidget()
        self.setCentralWidget(root)
        main = QHBoxLayout(root)
        main.setContentsMargins(0, 0, 0, 0)
        main.setSpacing(0)

        # Sidebar
        self.sidebar = QFrame()
        self.sidebar.setObjectName("sidebar")
        self.sidebar.setFixedWidth(245)

        side = QVBoxLayout(self.sidebar)
        side.setContentsMargins(14, 20, 14, 18)
        side.setSpacing(7)

        logo = QLabel("◈  CRYPTOLAB")
        logo.setFont(QFont("Arial", 18, QFont.Bold))
        side.addWidget(logo)

        tagline = QLabel("SECURITY TOOLKIT")
        tagline.setStyleSheet("color:#aab5c9;")
        side.addWidget(tagline)
        side.addSpacing(15)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.NoFrame)

        menu_area = QWidget()
        menu_layout = QVBoxLayout(menu_area)
        menu_layout.setContentsMargins(0, 0, 0, 0)
        menu_layout.setSpacing(7)

        self.add_section(menu_layout, "WORKSPACE")
        self.add_menu(menu_layout, "⌂  Dashboard", "home")

        self.add_section(menu_layout, "CRYPTOGRAPHY")
        self.add_menu(menu_layout, "✉  Message Encryption", "message")
        self.add_menu(menu_layout, "▦  Hashing & Passwords", "hash")

        self.add_section(menu_layout, "PUBLIC KEY SECURITY")
        self.add_menu(menu_layout, "🔑  RSA Encryption", "rsa")
        self.add_menu(menu_layout, "⇄  Diffie-Hellman", "dh")

        self.add_section(menu_layout, "BLOCKCHAIN")
        self.add_menu(menu_layout, "◈  Blockchain Lab", "blockchain")

        self.add_section(menu_layout, "PREFERENCES")
        self.add_menu(menu_layout, "⚙  Settings", "settings")

        menu_layout.addStretch()
        scroll.setWidget(menu_area)
        side.addWidget(scroll)

        footer = QLabel("CryptoLab  •  Learning Edition")
        footer.setStyleSheet("color:#aab5c9; padding:8px;")
        side.addWidget(footer)

        main.addWidget(self.sidebar)

        # Content
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(25, 22, 25, 22)

        top = QHBoxLayout()
        self.page_title = QLabel("Dashboard")
        self.page_title.setFont(QFont("Arial", 20, QFont.Bold))

        top.addWidget(self.page_title)
        top.addStretch()

        home_btn = QPushButton("← Dashboard")
        home_btn.clicked.connect(lambda: self.navigate("home"))
        top.addWidget(home_btn)

        content_layout.addLayout(top)

        self.stack = QStackedWidget()
        content_layout.addWidget(self.stack)

        main.addWidget(content, 1)

        # Pages
        self.pages = {
            "home": Dashboard(self.navigate),
            "message": SecureMessage(),
            "hash": HashTools(),
            "rsa": RSA_Tool(),
            "dh": DiffieHellman(),
            "blockchain": BlockchainTools(),
            "settings": self.create_settings()
        }

        self.page_names = {
            "home": "Dashboard",
            "message": "Message Encryption",
            "hash": "Hashing & Passwords",
            "rsa": "RSA Encryption",
            "dh": "Diffie-Hellman",
            "blockchain": "Blockchain Lab",
            "settings": "Settings"
        }

        for page in self.pages.values():
            self.stack.addWidget(page)

        self.set_theme()
        self.navigate("home")

    def add_section(self, layout, text):
        label = QLabel(text)
        label.setStyleSheet(
            "color:#9aa8bf; font-size:10px; font-weight:bold; padding:10px 5px 3px;"
        )
        layout.addWidget(label)

    def add_menu(self, layout, text, page):
        btn = QPushButton(text)
        btn.setCursor(Qt.PointingHandCursor)
        btn.clicked.connect(lambda checked=False, p=page: self.navigate(p))
        layout.addWidget(btn)
        self.menu_buttons[page] = btn

    def create_settings(self):
        page = QWidget()
        layout = QVBoxLayout(page)

        layout.addWidget(heading("Application Settings"))
        layout.addWidget(QLabel("Choose your preferred appearance."))

        self.theme_choice = QComboBox()
        self.theme_choice.addItems(["Light Mode", "Dark Mode"])
        self.theme_choice.currentIndexChanged.connect(self.change_theme)

        layout.addWidget(QLabel("Theme"))
        layout.addWidget(self.theme_choice)
        layout.addStretch()
        return page

    def navigate(self, page):
        if page not in self.pages:
            return

        self.stack.setCurrentWidget(self.pages[page])
        self.page_title.setText(self.page_names[page])

        for key, btn in self.menu_buttons.items():
            btn.setObjectName("active" if key == page else "")
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    def change_theme(self, index):
        self.dark_mode = index == 1
        self.set_theme()

    def set_theme(self):
        self.setStyleSheet(DARK if self.dark_mode else LIGHT)


# ===================== RUN APP =====================

if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")

    window = MainWindow()
    window.show()

    sys.exit(app.exec_())
