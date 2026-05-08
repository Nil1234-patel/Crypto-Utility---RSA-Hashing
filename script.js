/* ==========================================================================
   JavaScript (The Brain & Math)
   This file handles all the logic: Hashing, Key Generation, Encryption, and Decryption.
   ========================================================================== */

// ==========================================
// 1. UTILITY FUNCTIONS (Helper tools)
// ==========================================

/* This function shows a tiny popup notification at the bottom right (e.g., "Copied!") */
function showToast(msg) {
    const toast = document.getElementById('toast');
    toast.textContent = msg;
    toast.classList.add('show');
    // Hide it again after 3 seconds (3000 milliseconds)
    setTimeout(() => {
        toast.classList.remove('show');
    }, 3000);
}

/* This function copies text from a specific text box to the computer's clipboard */
function copyToClipboard(elementId) {
    const el = document.getElementById(elementId);
    if (!el.value) return; // Do nothing if it's empty
    navigator.clipboard.writeText(el.value).then(() => {
        showToast("Copied to clipboard!");
    }).catch(err => {
        console.error("Failed to copy", err);
    });
}

/* Cryptography deals with raw binary data (ArrayBuffers). 
   These two functions convert that binary data into Base64 strings (which look like normal text) 
   so we can display them in our text boxes. */
function arrayBufferToBase64(buffer) {
    let binary = '';
    const bytes = new Uint8Array(buffer);
    for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
    }
    return window.btoa(binary); // btoa converts binary to Base64 text
}

function base64ToArrayBuffer(base64) {
    const binary_string = window.atob(base64); // atob converts Base64 text back to binary
    const len = binary_string.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) {
        bytes[i] = binary_string.charCodeAt(i);
    }
    return bytes.buffer;
}

// Encoders to turn standard text into raw data that the crypto engine can understand
const encoder = new TextEncoder();
const decoder = new TextDecoder();

/* Adds the "-----BEGIN PUBLIC KEY-----" wrapper to make the keys look professional */
function formatKey(base64Key, type) {
    return `-----BEGIN ${type} KEY-----\n${base64Key.match(/.{1,64}/g).join('\n')}\n-----END ${type} KEY-----`;
}

/* Removes the "-----BEGIN..." wrapper so the crypto engine can process the raw key inside */
function stripKey(formattedKey) {
    return formattedKey.replace(/-----BEGIN.*-----/g, '')
        .replace(/-----END.*-----/g, '')
        .replace(/\s+/g, '');
}

// ==========================================
// 2. SHA-256 HASHING LOGIC
// ==========================================

/* 
   This runs every time you type a letter in the hash input box.
   It creates a one-way digital fingerprint of the text.
*/
async function calculateHash() {
    const input = document.getElementById('hashInput').value;
    if (!input) {
        document.getElementById('hashOutput').textContent = 'Hash will appear here...';
        return;
    }

    // Convert text into raw data
    const data = encoder.encode(input);

    // Ask the browser's built-in crypto engine to generate a SHA-256 hash
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);

    // Convert the raw hash binary into a readable Hexadecimal string (numbers 0-9 and letters a-f)
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    const hashHex = hashArray.map(b => b.toString(16).padStart(2, '0')).join('');

    // Display the fingerprint!
    document.getElementById('hashOutput').textContent = hashHex;
}

// ==========================================
// 3. RSA CRYPTOGRAPHY LOGIC
// ==========================================

/* Generates a new 2048-bit Public and Private key pair */
async function generateKeys() {
    try {
        // Ask the browser to generate RSA-OAEP keys
        const keyPair = await crypto.subtle.generateKey(
            {
                name: "RSA-OAEP",
                modulusLength: 2048, // The length of the key. Higher is more secure, but slower.
                publicExponent: new Uint8Array([1, 0, 1]), // Standard math constant
                hash: "SHA-256", // Used internally to pad the data for maximum security
            },
            true, // Allow us to export the keys so we can look at them
            ["encrypt", "decrypt"]
        );

        // Export the keys from the crypto engine into raw buffers
        const publicKeyBuffer = await crypto.subtle.exportKey("spki", keyPair.publicKey);
        const privateKeyBuffer = await crypto.subtle.exportKey("pkcs8", keyPair.privateKey);

        // Convert the raw buffers into Base64 text
        const pubBase64 = arrayBufferToBase64(publicKeyBuffer);
        const privBase64 = arrayBufferToBase64(privateKeyBuffer);

        // Display the keys in the UI with nice formatting
        document.getElementById('pubKeyDisplay').value = formatKey(pubBase64, "PUBLIC");
        document.getElementById('privKeyDisplay').value = formatKey(privBase64, "PRIVATE");

        // Auto-fill the encryption/decryption boxes below for convenience
        document.getElementById('encPubKey').value = formatKey(pubBase64, "PUBLIC");
        document.getElementById('decPrivKey').value = formatKey(privBase64, "PRIVATE");

        showToast("RSA Keys Generated!");
    } catch (error) {
        console.error(error);
        alert("Error generating keys: " + error.message);
    }
}

/* Encrypts (Locks) a message using a Public Key */
async function encryptMessage() {
    try {
        const message = document.getElementById('encMessage').value;
        const pubKeyStr = document.getElementById('encPubKey').value;

        if (!message || !pubKeyStr) {
            alert("Please provide both a message and a Public Key.");
            return;
        }

        // Step 1: Import the Public Key text back into the crypto engine
        const binaryDer = base64ToArrayBuffer(stripKey(pubKeyStr));
        const publicKey = await crypto.subtle.importKey(
            "spki",
            binaryDer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["encrypt"]
        );

        // Step 2: Convert the cleartext message into raw data
        const encodedMessage = encoder.encode(message);

        // Step 3: Tell the engine to mathematically encrypt the data!
        const encryptedBuffer = await crypto.subtle.encrypt(
            { name: "RSA-OAEP" },
            publicKey,
            encodedMessage
        );

        // Step 4: Display the scrambled ciphertext
        const encryptedBase64 = arrayBufferToBase64(encryptedBuffer);
        document.getElementById('encOutput').value = encryptedBase64;
        showToast("Message encrypted successfully!");

    } catch (error) {
        console.error(error);
        alert("Encryption failed. Ensure the Public Key is correct.");
    }
}

/* Decrypts (Unlocks) a message using a Private Key */
async function decryptMessage() {
    try {
        const encryptedStr = document.getElementById('decMessage').value;
        const privKeyStr = document.getElementById('decPrivKey').value;

        if (!encryptedStr || !privKeyStr) {
            alert("Please provide both the ciphertext and your Private Key.");
            return;
        }

        // Step 1: Import the Private Key text back into the crypto engine
        const binaryDer = base64ToArrayBuffer(stripKey(privKeyStr));
        const privateKey = await crypto.subtle.importKey(
            "pkcs8",
            binaryDer,
            { name: "RSA-OAEP", hash: "SHA-256" },
            true,
            ["decrypt"]
        );

        // Step 2: Convert the ciphertext text back into raw binary data
        const encryptedBuffer = base64ToArrayBuffer(encryptedStr);

        // Step 3: Tell the engine to mathematically decrypt the data!
        const decryptedBuffer = await crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            privateKey,
            encryptedBuffer
        );

        // Step 4: Decode the decrypted data back into readable text
        const decryptedMessage = decoder.decode(decryptedBuffer);
        document.getElementById('decOutput').value = decryptedMessage;
        showToast("Message decrypted successfully!");

    } catch (error) {
        console.error(error);
        alert("Decryption failed. Ensure the Private Key matches the Public Key used for encryption, and the ciphertext is valid.");
    }
}

// ==========================================
// 4. EDUCATIONAL RSA SANDBOX LOGIC
// ==========================================

// Helper: Greatest Common Divisor
function gcd(a, b) {
    while (b !== 0) {
        let temp = b;
        b = a % b;
        a = temp;
    }
    return a;
}

// Helper: Extended Euclidean Algorithm for Modular Inverse
function modInverse(e, phi) {
    let m0 = phi, t, q;
    let x0 = 0, x1 = 1;

    if (phi === 1) return 0;

    while (e > 1) {
        q = Math.floor(e / phi);
        t = phi;
        phi = e % phi;
        e = t;
        t = x0;
        x0 = x1 - q * x0;
        x1 = t;
    }

    if (x1 < 0) x1 += m0;
    return x1;
}

// Helper: Modular Exponentiation (base^exp % mod)
function modPow(base, exp, mod) {
    let res = 1;
    base = base % mod;
    while (exp > 0) {
        if (exp % 2 === 1) res = (res * base) % mod;
        exp = Math.floor(exp / 2);
        base = (base * base) % mod;
    }
    return res;
}

// Helper: Check if number is prime
function isPrime(num) {
    if (num <= 1) return false;
    if (num <= 3) return true;
    if (num % 2 === 0 || num % 3 === 0) return false;
    for (let i = 5; i * i <= num; i += 6) {
        if (num % i === 0 || num % (i + 2) === 0) return false;
    }
    return true;
}

// Update the Educational Sandbox UI whenever inputs change
function calculateEducationalKeys() {
    const errorEl = document.getElementById('eduError');
    if (!errorEl) return;
    errorEl.style.display = 'none';

    const p = parseInt(document.getElementById('eduP').value);
    const q = parseInt(document.getElementById('eduQ').value);
    let e = parseInt(document.getElementById('eduE').value);

    if (isNaN(p) || isNaN(q) || isNaN(e)) return;

    if (!isPrime(p) || !isPrime(q)) {
        errorEl.textContent = "Warning: p and q should be prime numbers!";
        errorEl.style.display = 'block';
    }

    const n = p * q;
    const phi = (p - 1) * (q - 1);

    document.getElementById('eduN').textContent = n;
    document.getElementById('eduPhi').textContent = phi;

    if (gcd(e, phi) !== 1) {
        errorEl.textContent = `Error: 'e' (${e}) must be coprime to phi (${phi}). Choose a different 'e'.`;
        errorEl.style.display = 'block';
        document.getElementById('eduD').textContent = "???";
        return;
    }

    const d = modInverse(e, phi);
    document.getElementById('eduD').textContent = d;
}

// Run encryption in sandbox
function educationalEncrypt() {
    const M = parseInt(document.getElementById('eduMessage').value);
    const n = parseInt(document.getElementById('eduN').textContent);
    const e = parseInt(document.getElementById('eduE').value);

    if (isNaN(M) || isNaN(n) || isNaN(e)) {
        alert("Please ensure all inputs and keys are valid numbers.");
        return;
    }

    if (M >= n) {
        alert(`Message M (${M}) must be strictly less than n (${n}).`);
        return;
    }

    const C = modPow(M, e, n);
    document.getElementById('eduCipher').value = C;
    showToast("Sandbox Encryption Complete!");
}

// Run decryption in sandbox
function educationalDecrypt() {
    const C = parseInt(document.getElementById('eduCipher').value);
    const n = parseInt(document.getElementById('eduN').textContent);
    const d = parseInt(document.getElementById('eduD').textContent);

    if (isNaN(C) || isNaN(n) || isNaN(d)) {
        alert("Please ensure you have encrypted a message first and have a valid private key 'd'.");
        return;
    }

    const M = modPow(C, d, n);
    document.getElementById('eduDecrypted').value = M;
    showToast("Sandbox Decryption Complete!");
}

// Initialize math on load
window.addEventListener('DOMContentLoaded', () => {
    calculateEducationalKeys();
});
