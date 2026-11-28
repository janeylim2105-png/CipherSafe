function toBase64(bytes) {
    let binary = "";
    for (let i = 0; i < bytes.length; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
}

function fromBase64(base64) {
    const binary = atob(base64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

async function generateKey(password, salt) {
    const encoder = new TextEncoder();

    const passwordKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt: salt,
            iterations: 600000,
            hash: "SHA-256"
        },
        passwordKey,
        {
            name: "AES-GCM",
            length: 256
        },
        false,
        ["encrypt", "decrypt"]
    );
}

async function encryptMessage() {
    const message = document.getElementById("plainText").value;
    const password = document.getElementById("encryptPassword").value;
    const output = document.getElementById("encryptedText");

    if (!message.trim()) {
        alert("Please enter a message to encrypt.");
        return;
    }

    if (password.length < 8) {
        alert("Please use a password with at least 8 characters.");
        return;
    }

    try {
        const salt = crypto.getRandomValues(new Uint8Array(16));
        const iv = crypto.getRandomValues(new Uint8Array(12));
        const key = await generateKey(password, salt);

        const encrypted = await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: iv },
            key,
            new TextEncoder().encode(message)
        );

        const encryptedBytes = new Uint8Array(encrypted);
        const combined = new Uint8Array(
            salt.length + iv.length + encryptedBytes.length
        );

        combined.set(salt, 0);
        combined.set(iv, salt.length);
        combined.set(encryptedBytes, salt.length + iv.length);

        output.value = toBase64(combined);
        alert("Message encrypted successfully!");
    } catch (error) {
        console.error("Encryption error:", error);
        alert("Encryption failed. Check Console for details.");
    }
}

async function decryptMessage() {
    const encryptedText = document.getElementById("cipherText").value.trim();
    const password = document.getElementById("decryptPassword").value;
    const output = document.getElementById("decryptedText");

    if (!encryptedText) {
        alert("Please enter the encrypted message.");
        return;
    }

    if (!password) {
        alert("Please enter your password.");
        return;
    }

    try {
        const combined = fromBase64(encryptedText);

        if (combined.length < 29) {
            throw new Error("Invalid encrypted data.");
        }

        const salt = combined.slice(0, 16);
        const iv = combined.slice(16, 28);
        const ciphertext = combined.slice(28);

        const key = await generateKey(password, salt);

        const decrypted = await crypto.subtle.decrypt(
            { name: "AES-GCM", iv: iv },
            key,
            ciphertext
        );

        output.value = new TextDecoder().decode(decrypted);
        alert("Message decrypted successfully!");
    } catch (error) {
        console.error("Decryption error:", error);
        output.value = "";
        alert("Decryption failed! Wrong password or invalid encrypted data.");
    }
}

async function copyEncryptedText() {
    const encryptedText = document.getElementById("encryptedText").value;

    if (!encryptedText) {
        alert("There is no encrypted message to copy.");
        return;
    }

    try {
        await navigator.clipboard.writeText(encryptedText);
        alert("Encrypted message copied successfully!");
    } catch (error) {
        alert("Unable to copy text. Please copy it manually.");
    }
}

window.encryptMessage = encryptMessage;
window.decryptMessage = decryptMessage;
window.copyEncryptedText = copyEncryptedText;

console.log("CipherSafe script loaded successfully.");