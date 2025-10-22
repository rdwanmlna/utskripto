from flask import Flask, request, render_template_string, send_file, redirect, url_for, flash
import base64
import io
import os
import numpy as np
from math import gcd

# Memastikan direktori untuk file output ada
OUT_DIR = 'out_files'
if not os.path.exists(OUT_DIR):
    os.makedirs(OUT_DIR, exist_ok=True)

app = Flask(__name__)
# Ganti dengan kunci yang aman!
app.secret_key = 'kunci-rahasia-yang-sangat-aman-dan-panjang' 

# -------------------- Utility helpers --------------------

def letters_only(s):
    """Menyaring hanya huruf alfabet dan mengubahnya menjadi huruf kecil."""
    return ''.join([c for c in s.lower() if c.isalpha()])

def clean_key_alpha(key):
    """Membersihkan kunci untuk sandi alfabetik (hanya huruf)."""
    return letters_only(key)

def to_numbers_alpha(text):
    """Mengubah teks menjadi daftar angka (a->0 ... z->25)."""
    return [ord(c) - 97 for c in text]

def from_numbers_alpha(nums):
    """Mengubah daftar angka menjadi teks (0->a ... 25->z)."""
    return ''.join(chr((n % 26) + 97) for n in nums)

# Modular inverse for integer
def modinv(a, m):
    """Menghitung invers modular a mod m."""
    a = a % m
    if a == 0:
        return None
    # extended gcd
    def egcd(a, b):
        if b == 0:
            return (1, 0, a)
        x, y, g = egcd(b, a % b)
        return (y, x - (a // b) * y, g)
    x, y, g = egcd(a, m)
    if g != 1:
        return None
    return x % m

# -------------------- Vigenere (alpha) --------------------

def vigenere_encrypt(plaintext, key):
    pt = letters_only(plaintext)
    k = clean_key_alpha(key)
    if not k:
        raise ValueError('Key must contain letters')
    pt_nums = to_numbers_alpha(pt)
    key_nums = to_numbers_alpha(k)
    out = []
    for i, val in enumerate(pt_nums):
        out.append((val + key_nums[i % len(key_nums)]) % 26)
    return from_numbers_alpha(out)

def vigenere_decrypt(ciphertext, key):
    ct = letters_only(ciphertext)
    k = clean_key_alpha(key)
    if not k:
        raise ValueError('Key must contain letters')
    ct_nums = to_numbers_alpha(ct)
    key_nums = to_numbers_alpha(k)
    out = []
    for i, val in enumerate(ct_nums):
        out.append((val - key_nums[i % len(key_nums)]) % 26)
    return from_numbers_alpha(out)

# -------------------- Auto-Key Vigenere --------------------

def autokey_encrypt(plaintext, key):
    pt = letters_only(plaintext)
    k = clean_key_alpha(key)
    if not k:
        raise ValueError('Key must contain letters')
    
    key_stream_text = k + pt 
    pt_nums = to_numbers_alpha(pt)
    key_nums = to_numbers_alpha(key_stream_text)
    
    key_nums_effective = key_nums[:len(pt_nums)] 
    
    out = [(pt_nums[i] + key_nums_effective[i]) % 26 for i in range(len(pt_nums))]
    return from_numbers_alpha(out)

def autokey_decrypt(ciphertext, key):
    ct = letters_only(ciphertext)
    k = clean_key_alpha(key)
    if not k:
        raise ValueError('Key must contain letters')
        
    key_stream = list(to_numbers_alpha(k))
    ct_nums = to_numbers_alpha(ct)
    out = []
    
    for i, c in enumerate(ct_nums):
        p = (c - key_stream[i]) % 26
        out.append(p)
        key_stream.append(p) 
        
    return from_numbers_alpha(out)

# -------------------- Extended Vigenere (bytes) --------------------

def extended_vigenere_encrypt_bytes(data_bytes, key_str):
    if not key_str:
        raise ValueError('Key required')
    key_bytes = key_str.encode('utf-8')
    out = bytearray()
    for i, b in enumerate(data_bytes):
        k = key_bytes[i % len(key_bytes)]
        out.append((b + k) % 256)
    return bytes(out)

def extended_vigenere_decrypt_bytes(data_bytes, key_str):
    if not key_str:
        raise ValueError('Key required')
    key_bytes = key_str.encode('utf-8')
    out = bytearray()
    for i, b in enumerate(data_bytes):
        k = key_bytes[i % len(key_bytes)]
        out.append((b - k) % 256)
    return bytes(out)

# -------------------- Playfair --------------------

def generate_playfair_square(key):
    key = letters_only(key).replace('j', 'i')
    square = []
    seen = set()
    for c in key + 'abcdefghijklmnopqrstuvwxyz':
        if c == 'j':
            c = 'i'
        if c not in seen:
            seen.add(c)
            square.append(c)
    return [square[i*5:(i+1)*5] for i in range(5)]

def playfair_prepare_text(text):
    t = letters_only(text).replace('j', 'i')
    i = 0
    while i < len(t) - 1:
        if t[i] == t[i+1]:
            t = t[:i+1] + 'x' + t[i+1:]
        i += 2
        
    if len(t) % 2 != 0:
        t += 'x'
    
    pairs = [(t[i], t[i+1]) for i in range(0, len(t), 2)]
    return pairs

def find_in_square(square, ch):
    for r in range(5):
        for c in range(5):
            if square[r][c] == ch:
                return r, c
    return None

def playfair_encrypt(plaintext, key):
    square = generate_playfair_square(key)
    pairs = playfair_prepare_text(plaintext)
    out = ''
    for a, b in pairs:
        ra, ca = find_in_square(square, a)
        rb, cb = find_in_square(square, b)
        if ra == rb:
            out += square[ra][(ca + 1) % 5]
            out += square[rb][(cb + 1) % 5]
        elif ca == cb:
            out += square[(ra + 1) % 5][ca]
            out += square[(rb + 1) % 5][cb]
        else:
            out += square[ra][cb]
            out += square[rb][ca]
    return out

def playfair_decrypt(ciphertext, key):
    square = generate_playfair_square(key)
    ct = letters_only(ciphertext).replace('j', 'i')
    if len(ct) % 2 != 0:
        raise ValueError("Ciphertext Playfair tidak valid (panjang ganjil)")
        
    out = ''
    for i in range(0, len(ct), 2):
        a, b = ct[i], ct[i+1]
        ra, ca = find_in_square(square, a)
        rb, cb = find_in_square(square, b)
        if ra == rb:
            out += square[ra][(ca - 1) % 5]
            out += square[rb][(cb - 1) % 5]
        elif ca == cb:
            out += square[(ra - 1) % 5][ca]
            out += square[(rb - 1) % 5][cb]
        else:
            out += square[ra][cb]
            out += square[rb][ca]
    return out

# -------------------- Affine --------------------

def affine_encrypt(text, a, b):
    pt = letters_only(text)
    if gcd(a, 26) != 1:
        raise ValueError('a must be coprime with 26')
    nums = to_numbers_alpha(pt)
    out = [ (a * n + b) % 26 for n in nums ]
    return from_numbers_alpha(out)

def affine_decrypt(ciphertext, a, b):
    ct = letters_only(ciphertext)
    inv = modinv(a, 26)
    if inv is None:
        raise ValueError('a not invertible mod 26')
    nums = to_numbers_alpha(ct)
    out = [ (inv * (n - b)) % 26 for n in nums ]
    return from_numbers_alpha(out)

# -------------------- Hill Cipher --------------------

def parse_matrix_from_string(s):
    rows = [r.strip() for r in s.strip().split(';') if r.strip()]
    mat = [ [int(x) % 26 for x in row.split(',')] for row in rows ]
    arr = np.array(mat, dtype=int)
    if arr.shape[0] != arr.shape[1]:
        raise ValueError('Matrix must be square')
    return arr

def matrix_modinv(mat, mod=26):
    n = mat.shape[0]
    det = int(round(np.linalg.det(mat)))
    det = det % mod
    inv_det = modinv(det, mod)
    if inv_det is None:
        return None
    
    cof = np.zeros((n,n), dtype=int)
    for r in range(n):
        for c in range(n):
            minor = np.delete(np.delete(mat, r, axis=0), c, axis=1)
            det_minor = np.linalg.det(minor)
            cofactor = int(round(det_minor)) * ((-1) ** (r + c))
            cof[c, r] = cofactor % mod 
            
    inv_mat = (inv_det * cof) % mod
    return inv_mat.astype(int)


def hill_encrypt(text, mat):
    pt = letters_only(text)
    n = mat.shape[0]
    nums = to_numbers_alpha(pt)
    while len(nums) % n != 0:
        nums.append(ord('x') - 97) # 'x' = 23
    res = []
    for i in range(0, len(nums), n):
        block = np.array(nums[i:i+n]).reshape((n,1))
        prod = (mat.dot(block) % 26).flatten().tolist()
        res.extend(prod)
    return from_numbers_alpha(res)


def hill_decrypt(ciphertext, mat):
    ct = letters_only(ciphertext)
    n = mat.shape[0]
    inv = matrix_modinv(mat)
    if inv is None:
        raise ValueError('Matrix not invertible mod 26')
    nums = to_numbers_alpha(ct)
    
    if len(nums) % n != 0:
        # Peringatan: Hill cipher harus memiliki panjang kelipatan n
        pass 
        
    res = []
    for i in range(0, len(nums), n):
        block = np.array(nums[i:i+n]).reshape((n,1))
        prod = (inv.dot(block) % 26).flatten().tolist()
        res.extend(prod)
    return from_numbers_alpha(res)

# -------------------- Columnar Transposition (bytes) --------------------

def columnar_transpose_encrypt_bytes(data_bytes, key_str):
    """KOREKSI: Mengisi grid row-wise lalu membaca column-wise."""
    if not key_str:
        raise ValueError('Key required for transposition')
    k = key_str
    cols = len(k)
    rows = (len(data_bytes) + cols - 1) // cols

    grid = [[0] * cols for _ in range(rows)] 
    
    idx = 0
    for r in range(rows):
        for c in range(cols):
            if idx < len(data_bytes):
                grid[r][c] = data_bytes[idx]
            else:
                grid[r][c] = 0 # padding
            idx += 1

    order = sorted(range(cols), key=lambda i: (k[i], i))
    
    out = bytearray()
    for col_idx in order:
        for r in range(rows):
            out.append(grid[r][col_idx])
            
    return bytes(out), rows


def columnar_transpose_decrypt_bytes(data_bytes, key_str, rows):
    k = key_str
    cols = len(k)
    if cols == 0:
        raise ValueError('Key required')
        
    col_len = rows
    
    order = sorted(range(cols), key=lambda i: (k[i], i))
    
    cols_data = [None] * cols
    idx = 0
    for original_col_idx in order:
        cols_data[original_col_idx] = data_bytes[idx:idx+col_len]
        idx += col_len
        
    out = bytearray()
    for r in range(rows):
        for c in range(cols):
            if r < len(cols_data[c]):
                out.append(cols_data[c][r])
            
    return bytes(out).rstrip(b'\x00')

# -------------------- Super encryption: Extended Vigenere + Column Transposition --------------------

def super_encrypt_bytes(data_bytes, key_ext_vig, key_trans):
    ev = extended_vigenere_encrypt_bytes(data_bytes, key_ext_vig)
    ct, rows = columnar_transpose_encrypt_bytes(ev, key_trans)
    return ct, rows


def super_decrypt_bytes(cipher_bytes, key_ext_vig, key_trans, rows):
    ev_back = columnar_transpose_decrypt_bytes(cipher_bytes, key_trans, rows)
    plain = extended_vigenere_decrypt_bytes(ev_back, key_ext_vig)
    return plain

# -------------------- Simplified Enigma (letter-only) --------------------

ROTORS = [
    "ekmflgdqvzntowyhxuspaibrcj", 
    "ajdksiruxblhwtmcqgznpyfvoe", 
    "bdfhjlcprtxvznyeiwgakmusqo"  
]
REFLECTOR = "yruhqsldpxngokmiebfzcwvjat" 

def enigma_process(text, key_rotors, ring_settings, plugboard_pairs, encrypt=True):
    t = letters_only(text)
    if not t:
        return ''
        
    plug_map = {c:c for c in 'abcdefghijklmnopqrstuvwxyz'}
    for a,b in plugboard_pairs:
        plug_map[a] = b
        plug_map[b] = a
        
    rotor_pos = [ord(p)-97 for p in key_rotors[:3].ljust(3,'a')]
    ring = [ord(r)-97 for r in ring_settings[:3].ljust(3,'a')]
    
    rotor_maps = []
    rotor_inv_maps = []
    for r in ROTORS:
        nums = [ord(c)-97 for c in r]
        rotor_maps.append(nums)
        inv = [0]*26
        for i,v in enumerate(nums): inv[v]=i
        rotor_inv_maps.append(inv)
        
    out = ''
    for ch in t:
        # Step Rotor 3
        rotor_pos[2] = (rotor_pos[2] + 1) % 26
        
        # Plugboard IN
        c = ord(plug_map[ch]) - 97 
        
        # Forward
        for i in reversed(range(3)):
            offset = (c + rotor_pos[i] - ring[i]) % 26
            c = rotor_maps[i][offset]
            c = (c - rotor_pos[i] + ring[i]) % 26
            
        # Reflektor
        c = ord(REFLECTOR[c]) - 97
        
        # Backward
        for i in range(3):
            offset = (c + rotor_pos[i] - ring[i]) % 26
            c = rotor_inv_maps[i][offset]
            c = (c - rotor_pos[i] + ring[i]) % 26
            
        # Plugboard OUT
        out_ch = plug_map[chr(c+97)]
        out += out_ch
        
    return out

# -------------------- File packaging helpers --------------------

META_PREFIX = b'CRYPTOAPPv1;'

def package_file_cipher(original_filename, cipher_bytes):
    name_bytes = original_filename.encode('utf-8')
    header = META_PREFIX + str(len(name_bytes)).encode('ascii') + b';' + name_bytes + b';'
    return header + cipher_bytes


def unpack_file_cipher(data_bytes):
    if not data_bytes.startswith(META_PREFIX):
        return None, data_bytes
    
    rest = data_bytes[len(META_PREFIX):]
    idx = rest.find(b';')
    if idx == -1:
        return None, data_bytes
    
    try:
        ln = int(rest[:idx].decode('ascii'))
    except ValueError:
        return None, data_bytes
        
    name_start = idx + 1
    name_end = name_start + ln
    
    if name_end >= len(rest) or rest[name_end] != ord(b';'):
        return None, data_bytes
        
    name = rest[name_start:name_end].decode('utf-8', errors='replace')
    payload = rest[name_end + 1:]
    
    return name, payload

# -------------------- Flask routes & HTML --------------------

TEMPLATE = """
<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>TUGAS KRIPTOGRAFI</title>
<style>
body {
    font-family: 'Roboto', sans-serif;
    background-color: #121212;
    color: #e0e0e0;
    margin: 0;
    padding: 0;
    text-align: center;
}
.container {
    max-width: 800px;
    margin: 50px auto;
    padding: 40px;
    background-color: #1e1e1e;
    border-radius: 16px;
    box-shadow: 0 10px 30px rgba(0,0,0,0.6);
    text-align: left;
}
label {
    display: block;
    font-weight: 500;
    margin-bottom: 10px;
    color: #b0b0b0;
}
.key, select, input, textarea, button {
    width: 70%;
    max-width: 500px;
    padding: 14px 20px;
    border-radius: 12px;
    border: none;
    background-color: #2c2c2c !important;
    color: #e0e0e0;
    font-size: 1rem;
    box-shadow: inset 2px 2px 6px rgba(0,0,0,0.7), inset -2px -2px 6px rgba(255,255,255,0.05);
    transition: all 0.3s ease;
    display: block;
    margin: 0 auto 15px auto;
}
.key:focus, select:focus, input:focus, textarea:focus {
    box-shadow: 0 0 10px #00fff0, inset 2px 2px 6px rgba(0,0,0,0.7), inset -2px -2px 6px rgba(255,255,255,0.05);
    outline: none;
}
button {
    background: linear-gradient(135deg, #00fff0, #0080ff);
    color: #121212;
    cursor: pointer;
    font-weight: 600;
    width: 40%;
    max-width: 200px;
}
textarea {
    height: 120px;
}
.outbox textarea {
    width: 70%;
    max-width: 500px;
    margin: 0 auto;
    display: block;
}

input[type="file"] {
    padding: 8px 10px;
    width: 70%;
    max-width: 500px;
}
</style>
</head>
<body>
<div class="container">
  <h2>TUGAS KRIPTOGRAFI</h2>
  {% with messages = get_flashed_messages() %}
    {% if messages %}
      <div style="color: red; background-color: #3e2723; padding: 10px; border-radius: 8px; margin-bottom: 20px;">
        <strong>Error:</strong>
        <ul>
        {% for message in messages %}
          <li>{{ message }}</li>
        {% endfor %}
        </ul>
      </div>
    {% endif %}
  {% endwith %}
  
  <form method="post" enctype="multipart/form-data" action="{{ url_for('process') }}">
    <div>
      <label>Mode:</label>
      <select name="mode">
        <option value="encrypt" {% if mode=='encrypt' %}selected{% endif %}>Encrypt</option>
        <option value="decrypt" {% if mode=='decrypt' %}selected{% endif %}>Decrypt</option>
      </select>
    </div>
    <div>
      <label>Cipher:</label>
      <select name="cipher" onchange="this.form.submit()">
        <option value="vigenere" {% if cipher=='vigenere' %}selected{% endif %}>Vigenere (26 huruf alfabet)</option>
        <option value="autokey" {% if cipher=='autokey' %}selected{% endif %}>Auto-Key Vigenere (26 huruf alfabet)</option>
        <option value="extended" {% if cipher=='extended' %}selected{% endif %}>Extended Vigenere (256 karakter/bytes)</option>
        <option value="playfair" {% if cipher=='playfair' %}selected{% endif %}>Playfair (26 huruf alfabet)</option>
        <option value="affine" {% if cipher=='affine' %}selected{% endif %}>Affine (26 huruf alfabet)</option>
        <option value="hill" {% if cipher=='hill' %}selected{% endif %}>Hill (26 huruf alfabet)</option>
        <option value="super" {% if cipher=='super' %}selected{% endif %}>Super Enkripsi (Extended Vigenere + Transposisi Kolom)</option>
        <option value="enigma" {% if cipher=='enigma' %}selected{% endif %}>Enigma (Sederhana)</option>
      </select>
    </div>
    
    <hr style="border-color: #333; margin: 20px auto; width: 70%;" />
    
    <div>
      <label>Input Teks:</label>
      <textarea name="message" placeholder="Masukkan pesan teks di sini...">{{ message_in }}</textarea>
    </div>
    
    <div>
      <label>Atau Upload File:</label>
      <input type="file" name="file" />
    </div>
    
    <hr style="border-color: #333; margin: 20px auto; width: 70%;" />

    <div>
      <label>Key (Vigenere/Extended Vigenere):</label>
      <input class="key" name="key" value="{{ key_in }}" placeholder="Kunci Teks" />
    </div>
    
    <hr style="border-color: #333; margin: 20px auto; width: 70%;" />

    <div>
      <label>Affine Cipher (Parameter a, b):</label>
      <input name="affine_params" value="{{ affine_params_in }}" placeholder="e.g. 5,8" class="key" />
    </div>
    
    <div>
      <label>Hill Cipher (Matrix K - Baris dipisah ';', angka dipisah ',')> (e.g. 3,3;2,5):</label>
      <input name="hill_matrix" value="{{ hill_matrix_s_in }}" class="key" />
    </div>
    
    <div>
      <label>Super Enkripsi (Kunci Transposisi):</label>
      <input name="trans_key" value="{{ trans_key_in }}" placeholder="Kunci Transposisi Kolom" class="key" />
    </div>
    
    <div>
      <label>Enigma (RotorPos,Ring,PlugPair1,PlugPair2...) (e.g. abc,abc,ab,cd):</label>
      <input name="enigma_settings" value="{{ enigma_settings_in }}" placeholder="e.g. abc,abc,ab,cd" class="key" />
    </div>
    
    <div style="margin-top:20px">
      <button type="submit">Run</button>
    </div>
  </form>

  {% if result %}
  <hr style="border-color: #00fff0; margin: 40px auto; width: 80%;" />
  <h3>Hasil (mode={{mode}} | cipher={{cipher}})</h3>
  <div class="outbox" style="text-align: center;">
    {% if raw_output != '(binary data)' %}
    <div><strong>Output Teks:</strong></div>
    <pre style="white-space: pre-wrap; word-wrap: break-word; background-color: #3c3c3c; padding: 10px; border-radius: 8px; width: 70%; max-width: 500px; margin: 10px auto;">{{ raw_output }}</pre>
    {% else %}
    <div><strong>Output Binary/File:</strong> {{ download_name }}</div>
    <div style="color: orange; margin-bottom: 10px;">{{ raw_output }}</div>
    {% endif %}
    
    <div><strong>Output Base64:</strong></div>
    <textarea readonly>{{ b64_display }}</textarea>
    
    {% if download_url %}
    <a href="{{ download_url }}" download="{{ download_name }}" style="display: inline-block; margin-top: 15px; padding: 10px 20px; background-color: #0080ff; color: white; border-radius: 8px; text-decoration: none; font-weight: bold;">
        &#x1F4BE; Download File Hasil
    </a>
    {% endif %}
  </div>
  {% endif %}

</div>
</body>
</html>
"""

@app.route('/', methods=['GET', 'POST'])
def index():
    if request.method == 'POST':
        cipher = request.form.get('cipher', 'vigenere')
        return render_template_string(TEMPLATE, cipher=cipher)
        
    return render_template_string(TEMPLATE, 
                                  result=None, 
                                  mode='encrypt', 
                                  cipher='vigenere',
                                  message_in='',
                                  key_in='',
                                  affine_params_in='',
                                  hill_matrix_s_in='',
                                  trans_key_in='',
                                  enigma_settings_in='')

@app.route('/process', methods=['POST'])
def process():
    mode = request.form.get('mode', 'encrypt')
    cipher = request.form.get('cipher', 'vigenere')
    key = request.form.get('key','')
    affine_params = request.form.get('affine_params','')
    hill_matrix_s = request.form.get('hill_matrix','')
    trans_key = request.form.get('trans_key','')
    enigma_settings = request.form.get('enigma_settings','')
    message = request.form.get('message','')
    file = request.files.get('file')

    is_file = (file and file.filename != '')
    filename = None
    input_bytes = None
    
    input_data = {
        'mode': mode,
        'cipher': cipher,
        'message_in': message,
        'key_in': key,
        'affine_params_in': affine_params,
        'hill_matrix_s_in': hill_matrix_s,
        'trans_key_in': trans_key,
        'enigma_settings_in': enigma_settings
    }
    
    try:
        if is_file:
            filename = file.filename
            input_bytes = file.read()
            if not input_bytes:
                 raise ValueError("File is empty.")
        elif message:
            input_bytes = message.encode('utf-8')
        else:
            raise ValueError('Input (message or file) is required.')

        # --- Logika Proses Kriptografi ---
        result_bytes = None
        raw_output = ''
        download_name = None
        rows_super = 0 
        
        # Penanganan kasus ciphers letter-only 
        if cipher in ['vigenere', 'autokey', 'playfair', 'affine', 'hill', 'enigma']:
            if is_file:
                flash(f"Cipher {cipher} hanya mendukung teks. Menggunakan pesan teks.")
            
            if not message:
                 raise ValueError(f"Cipher {cipher} requires text input in the message field.")
                 
            out_text = ''
            if cipher == 'vigenere':
                if mode == 'encrypt':
                    out_text = vigenere_encrypt(message, key)
                else:
                    out_text = vigenere_decrypt(message, key)
            elif cipher == 'autokey':
                if mode == 'encrypt':
                    out_text = autokey_encrypt(message, key)
                else:
                    out_text = autokey_decrypt(message, key)
            elif cipher == 'playfair':
                if mode == 'encrypt':
                    out_text = playfair_encrypt(message, key)
                else:
                    out_text = playfair_decrypt(message, key)
            elif cipher == 'affine':
                if not affine_params:
                    raise ValueError('Affine requires a and b parameters (e.g. 5,8)')
                a,b = [int(x.strip()) for x in affine_params.split(',')]
                if mode == 'encrypt':
                    out_text = affine_encrypt(message, a, b)
                else:
                    out_text = affine_decrypt(message, a, b)
            elif cipher == 'hill':
                if not hill_matrix_s:
                    raise ValueError('Hill requires matrix input (e.g. 3,3;2,5)')
                mat = parse_matrix_from_string(hill_matrix_s)
                if mode == 'encrypt':
                    out_text = hill_encrypt(message, mat)
                else:
                    out_text = hill_decrypt(message, mat)
            elif cipher == 'enigma':
                parts = [p.strip() for p in enigma_settings.split(',') if p.strip()]
                rotorpos = parts[0] if len(parts)>0 else 'aaa'
                ring = parts[1] if len(parts)>1 else 'aaa'
                plugs = parts[2:] if len(parts)>2 else []
                plug_pairs = []
                for p in plugs:
                    if len(p) % 2 == 0:
                        for i in range(0,len(p),2):
                            plug_pairs.append((p[i], p[i+1]))
                out_text = enigma_process(message, rotorpos, ring, plug_pairs) 
            
            raw_output = out_text
            result_bytes = out_text.encode('ascii')
            
        # Penanganan ciphers byte-based (Extended Vigenere, Super Enkripsi)
        elif cipher in ['extended', 'super']:
            
            # Extended Vigenere
            if cipher == 'extended':
                if mode == 'encrypt':
                    ct = extended_vigenere_encrypt_bytes(input_bytes, key)
                    result_bytes = ct
                    
                    # PERBAIKAN: Output Extended Vigenere dari input teks harusnya Base64
                    if not is_file:
                        raw_output = base64.b64encode(ct).decode('ascii') 
                    else:
                        raw_output = "(binary data)"
                        
                else: # Decrypt
                    pt = extended_vigenere_decrypt_bytes(input_bytes, key)
                    result_bytes = pt
                    
                    maybe_name, payload = unpack_file_cipher(pt)
                    if maybe_name:
                        download_name = maybe_name
                        result_bytes = payload
                        raw_output = f"Decrypted file recovered: {maybe_name} (binary)"
                    else:
                        # Jika dekripsi dari input teks/base64, coba decode ke teks
                        if not is_file:
                            try:
                                raw_output = pt.decode('utf-8')
                            except UnicodeDecodeError:
                                # Fallback jika bukan UTF-8 (misal Latin-1)
                                raw_output = pt.decode('latin1', errors='replace')
                        else:
                            raw_output = "(binary data)"

                        
            # Super Enkripsi
            elif cipher == 'super':
                if not trans_key:
                    raise ValueError('Super encryption requires a columnar transposition key')
                    
                if mode == 'encrypt':
                    ct, rows = super_encrypt_bytes(input_bytes, key, trans_key)
                    meta = rows.to_bytes(2, 'little')
                    result_bytes = meta + ct
                    raw_output = '(binary data)'
                    rows_super = rows
                    
                else: # Decrypt
                    if len(input_bytes) < 2:
                        raise ValueError("Ciphertext Super Enkripsi terlalu pendek (missing row info)")
                    
                    rows = int.from_bytes(input_bytes[:2], 'little')
                    ct = input_bytes[2:]
                    
                    if rows <= 0:
                        raise ValueError("Invalid row count in ciphertext header.")

                    pt = super_decrypt_bytes(ct, key, trans_key, rows)
                    result_bytes = pt
                    
                    maybe_name, payload = unpack_file_cipher(pt)
                    if maybe_name:
                        download_name = maybe_name
                        result_bytes = payload
                        raw_output = f"Decrypted file recovered: {maybe_name} (binary)"
                    else:
                        raw_output = '(binary data)'

        else:
            raise ValueError('Unknown cipher')
            
        # --- Penanganan Output Akhir & Download ---

        if is_file and mode == 'encrypt':
            if cipher != 'super':
                packaged = package_file_cipher(filename, result_bytes)
                result_bytes = packaged
                
            download_name = filename + '.enc'
        elif not download_name:
             if mode == 'decrypt' and is_file:
                 download_name = (filename.replace('.enc', '') if filename.endswith('.enc') else filename)
             else:
                 download_name = f'result_{cipher}_{mode}.bin'

        safe_path = os.path.join(OUT_DIR, download_name)
        with open(safe_path, 'wb') as f:
            f.write(result_bytes)

        b64 = base64.b64encode(result_bytes).decode('ascii')
        b64_display = ''.join(b64.split()) 

        download_url = url_for('download_file', fname=os.path.basename(safe_path))
        
        if cipher == 'super' and mode == 'encrypt':
             input_data['message_in'] = f"(Encrypted file with {len(input_bytes)} bytes, {rows_super} rows)"
        elif is_file:
             input_data['message_in'] = f"(Processed file: {filename})"
             
        return render_template_string(TEMPLATE, 
                                      result=True, 
                                      raw_output=raw_output, 
                                      b64_display=b64_display, 
                                      download_url=download_url, 
                                      download_name=download_name,
                                      **input_data)

    except Exception as e:
        flash(f'Error: {str(e)}')
        return render_template_string(TEMPLATE, 
                                      result=None, 
                                      **input_data)

@app.route('/download/<path:fname>')
def download_file(fname):
    path = os.path.join(OUT_DIR, fname)
    
    if not os.path.commonpath([os.path.abspath(path), os.path.abspath(OUT_DIR)]) == os.path.abspath(OUT_DIR):
        flash('Invalid file path.')
        return redirect(url_for('index'))
        
    if not os.path.exists(path):
        flash('File not found')
        return redirect(url_for('index'))
        
    return send_file(path, as_attachment=True, download_name=fname)

if __name__ == '__main__':
    # Pastikan numpy terinstal: pip install numpy flask
    app.run(debug=True, host='127.0.0.1', port=5000)
