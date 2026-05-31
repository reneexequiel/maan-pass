#Archivo: main.py
#Autor: Rene Marambio Andueza
#Fecha: 26-11-23
#Descripcion: Crud que sirve para almacenar contraseñas generadas de forma aleatoria
#Modulo y bibliotecas a importar: sqlite3, tkinter, ttk, cryptography, sv_ttk
#Base datos usado: SQLITE3

import base64
import os
import sqlite3
import sys
import tkinter as tk
from tkinter import ttk, messagebox, simpledialog

import sv_ttk
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


# ---------------------- Cifrado con clave maestra ----------------------
SALT_FILE = "salt.bin"
VERIFY_FILE = "verify.bin"
VERIFY_TOKEN = b"clave-maestra-valida"
PBKDF2_ITERATIONS = 480_000


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def setup_master_password(parent):
    while True:
        pw = simpledialog.askstring(
            "Configurar clave maestra",
            "Crea una clave maestra (no se podra recuperar si la olvidas):",
            show="*", parent=parent,
        )
        if pw is None:
            return None
        if len(pw) < 6:
            messagebox.showwarning("Clave muy corta", "Usa al menos 6 caracteres.")
            continue
        confirm = simpledialog.askstring(
            "Confirmar clave maestra", "Repite la clave:",
            show="*", parent=parent,
        )
        if confirm is None:
            return None
        if pw != confirm:
            messagebox.showerror("Error", "Las claves no coinciden.")
            continue
        return pw


def unlock_master_password(parent, salt, verify_blob):
    for intento in range(3):
        pw = simpledialog.askstring(
            "Clave maestra", "Ingresa tu clave maestra:",
            show="*", parent=parent,
        )
        if pw is None:
            return None
        key = derive_key(pw, salt)
        try:
            Fernet(key).decrypt(verify_blob)
            return key
        except InvalidToken:
            restantes = 2 - intento
            if restantes > 0:
                messagebox.showerror(
                    "Error", f"Clave incorrecta. Intentos restantes: {restantes}"
                )
    messagebox.showerror("Error", "Demasiados intentos fallidos.")
    return None


def initialize_crypto(parent):
    if os.path.exists(SALT_FILE) and os.path.exists(VERIFY_FILE):
        with open(SALT_FILE, "rb") as f:
            salt = f.read()
        with open(VERIFY_FILE, "rb") as f:
            verify_blob = f.read()
        key = unlock_master_password(parent, salt, verify_blob)
        return Fernet(key) if key else None

    pw = setup_master_password(parent)
    if pw is None:
        return None
    salt = os.urandom(16)
    key = derive_key(pw, salt)
    instance = Fernet(key)
    verify_blob = instance.encrypt(VERIFY_TOKEN)
    with open(SALT_FILE, "wb") as f:
        f.write(salt)
    with open(VERIFY_FILE, "wb") as f:
        f.write(verify_blob)
    return instance


def encrypt_pw(plaintext: str) -> str:
    return fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")


def decrypt_pw(ciphertext: str) -> str:
    if not ciphertext:
        return ""
    try:
        return fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        return "<error>"


# ---------------------- Entorno grafico ----------------------
root = tk.Tk()
root.withdraw()  # ocultar mientras se autentica
root.title("Registro de contraseñas")
root.geometry("1300x480")  #tamaño inicial (ancho x alto), redimensionable
root.minsize(900, 400)
root.resizable(True, True)

fernet = initialize_crypto(root)
if fernet is None:
    root.destroy()
    sys.exit(0)

root.deiconify()
sv_ttk.set_theme("light")  # tema moderno para que el Switch funcione
my_tree = ttk.Treeview(root)


def reverse(tuples):
    new_tup = tuples[::-1]
    return new_tup


PASSWORD_MASK = "••••••"
passwords_hidden = True  # estado inicial: ocultas
real_passwords = {}  # itemId -> contrasena real (para que el doble-click funcione)


CREATE_TABLE_SQL = """CREATE TABLE IF NOT EXISTS registro(
    itemId TEXT, itemSitio TEXT, itemUsuario TEXT, itemContraseña TEXT, itemNota TEXT
)"""


def refresh_tree():
    for data in my_tree.get_children():
        my_tree.delete(data)
    real_passwords.clear()
    for result in reverse(read()):
        real_passwords[str(result[0])] = result[3]
        display = (
            result[0], result[1], result[2],
            PASSWORD_MASK if passwords_hidden else result[3],
            result[4],
        )
        my_tree.insert(parent='', index=0, iid=result, text="", values=display, tag="orow")
    my_tree.tag_configure('orow', background="#EEEEEE")
    my_tree.grid(row=1, column=5, columnspan=4, rowspan=6, padx=10, pady=10)


def toggle_passwords():
    global passwords_hidden
    passwords_hidden = not show_passwords_var.get()
    refresh_tree()


#se crea la funcion insert en sqlite3 para crear la tabla registro e insertar los datos
def insert(id, sitio, usuario, contraseña, nota):
    with sqlite3.connect("data.db") as conn:
        cursor = conn.cursor()
        cursor.execute(CREATE_TABLE_SQL)
        cursor.execute(
            "INSERT INTO registro VALUES (?, ?, ?, ?, ?)",
            (id, sitio, usuario, encrypt_pw(contraseña), nota),
        )

#se crea la funcion delete en sqlite3 para borrar los registros almacenados.
def delete(data):
    with sqlite3.connect("data.db") as conn:
        cursor = conn.cursor()
        cursor.execute(CREATE_TABLE_SQL)
        cursor.execute("DELETE FROM registro WHERE itemId = ?", (data,))

#se crea la funcion update para actualizar los registros en la base de datos
def update(id, sitio, usuario, contraseña, nota, idSitio):
    with sqlite3.connect("data.db") as conn:
        cursor = conn.cursor()
        cursor.execute(CREATE_TABLE_SQL)
        cursor.execute(
            """UPDATE registro
               SET itemId = ?, itemSitio = ?, itemUsuario = ?,
                   itemContraseña = ?, itemNota = ?
               WHERE itemId = ?""",
            (id, sitio, usuario, encrypt_pw(contraseña), nota, idSitio),
        )

#se crea la funcion read para leer los registros de la base de datos
def read():
    with sqlite3.connect("data.db") as conn:
        cursor = conn.cursor()
        cursor.execute(CREATE_TABLE_SQL)
        cursor.execute("SELECT * FROM registro")
        rows = cursor.fetchall()
    results = [(r[0], r[1], r[2], decrypt_pw(r[3]), r[4]) for r in rows]
    print("Se leen los siguientes datos: ", results, sep="|")
    return results

#se crea la funcion seleccionar_registros para seleccionar los datos mostrados
def seleccionar_registros(event):
    seleccion = my_tree.selection()[0]
    valores = my_tree.item(seleccion)["values"]
    item_id = str(valores[0])
    contrasena = real_passwords.get(item_id, str(valores[3]))
    limpiar_data()
    entryId.insert(0, item_id)
    entrySitio.insert(0, str(valores[1]))
    entryUsuario.insert(0, str(valores[2]))
    entryContraseña.insert(0, contrasena)
    entryNota.insert(0, str(valores[4]))

#se crea la funcion limpiar_data para limpiar los datos mostrados en los entry
def limpiar_data():
    entryId.delete(0, tk.END)
    entrySitio.delete(0, tk.END)
    entryUsuario.delete(0, tk.END)
    entryContraseña.delete(0, tk.END)
    entryNota.delete(0, tk.END)
    entryId.focus() #esta linea de codigo envia el cursor al primer entry luego de limpiarlos

#se crea la funcion insert_data para insertar los registros en la tabla
def insert_data():
    itemId = entryId.get().strip()
    itemSitio = entrySitio.get().strip()
    itemUsuario = entryUsuario.get().strip()
    itemContraseña = entryContraseña.get().strip()
    itemNota = entryNota.get().strip()

    campos = {
        "ID": itemId,
        "Sitio": itemSitio,
        "Usuario": itemUsuario,
        "Contraseña": itemContraseña,
        "Nota": itemNota,
    }
    vacios = [nombre for nombre, valor in campos.items() if valor == ""]
    if vacios:
        for nombre in vacios:
            print(f"Error Inserting {nombre}")
        return

    print("Se ingreso los siguientes datos: ", itemId, itemSitio, itemUsuario, itemContraseña, itemNota, sep=" | ")
    insert(itemId, itemSitio, itemUsuario, itemContraseña, itemNota)
    refresh_tree()

#se crea la funcion delete_data para borrar los registros de la tabla
def delete_data():
    selected_item = my_tree.selection()[0]
    deleteData = str(my_tree.item(selected_item)['values'][0])
    delete(deleteData)
    print("Se borro el registro: ", deleteData)
    refresh_tree()

#se crea la funcion update_data para actualizar los registros en la tabla
def update_data():
    selected_item = my_tree.selection()[0]
    update_name = my_tree.item(selected_item)['values'][0]
    update(entryId.get(), entrySitio.get(), entryUsuario.get(), entryContraseña.get(), entryNota.get(), update_name)
    print("Se actualizaron los siguientes datos: ", entryId.get(), "|" ,entrySitio.get(), "|" ,entryUsuario.get(), "|" ,entryContraseña.get(), "|", entryNota.get())
    refresh_tree()

#se crea los label para los entry y titulo del software
titlelabel = ttk.Label(root, text="Registro de contraseñas", font=('Arial bold', 30))
titlelabel.grid(row=0, column=0, columnspan=5, padx=20, pady=20)

idlabel = ttk.Label(root, text="ID", font=('Arial bold', 10))
sitiolabel = ttk.Label(root, text="Sitio", font=('Arial bold', 10))
usuariolabel = ttk.Label(root, text="Usuario", font=('Arial bold', 10))
contraseñalabel = ttk.Label(root, text="Contraseña", font=('Arial bold', 10))
notalabel = ttk.Label(root, text="Nota", font=('Arial bold', 10))

#se posiciona los label con grid
idlabel.grid(row=1, column=0, padx=10, pady=10)
sitiolabel.grid(row=2, column=0, padx=10, pady=10)
usuariolabel.grid(row=3, column=0, padx=10, pady=10)
contraseñalabel.grid(row=4, column=0, padx=10, pady=10)
notalabel.grid(row=5, column=0, padx=10, pady=10)

#se crea los entry para ingresar los datos
entryId = ttk.Entry(root, width=25, font=('Arial bold', 15))
entrySitio = ttk.Entry(root, width=25, font=('Arial bold', 15))
entryUsuario = ttk.Entry(root, width=25, font=('Arial bold', 15))
entryContraseña = ttk.Entry(root, width=25, font=('Arial bold', 15))
entryNota = ttk.Entry(root, width=25, font=('Arial bold', 15))

#se posiciona los entry
entryId.grid(row=1, column=1, columnspan=3, padx=5, pady=5)
entrySitio.grid(row=2, column=1, columnspan=3, padx=5, pady=5)
entryUsuario.grid(row=3, column=1, columnspan=3, padx=5, pady=5)
entryContraseña.grid(row=4, column=1, columnspan=3, padx=5, pady=5)
entryNota.grid(row=5, column=1, columnspan=3, padx=5, pady=5)

#se crea los botones ingresar, actualizar, limpiar y eliminar
buttonenter = ttk.Button(root, text="Ingresar", width=10, command=insert_data)
buttonenter.grid(row=6, column=0, columnspan=1, padx=5, pady=5)

buttonupdate = ttk.Button(root, text="Actualizar", width=10, command=update_data)
buttonupdate.grid(row=6, column=1, columnspan=1, padx=5, pady=5)

buttondelete = ttk.Button(root, text="Eliminar", width=10, command=delete_data)
buttondelete.grid(row=6, column=2, columnspan=1, padx=5, pady=5)

buttonlimpiar = ttk.Button(root, text="Limpiar", width=10, command=limpiar_data)
buttonlimpiar.grid(row=6, column=3, columnspan=1, padx=5, pady=5)

#switch para mostrar/ocultar las contrasenas en la tabla
show_passwords_var = tk.BooleanVar(value=False)  # False = ocultas
buttonToggle = ttk.Checkbutton(
    root,
    text="Mostrar contraseñas",
    style="Switch.TCheckbutton",
    variable=show_passwords_var,
    command=toggle_passwords,
)
buttonToggle.grid(row=0, column=5, padx=15, pady=10, sticky="w")

#se crea la tabla para visualizar los registros ingresados
style = ttk.Style()
style.configure("Treeview.Heading", font=('Arial bold', 15))

my_tree['columns'] = ("ID", "Sitio", "Usuario", "Contraseña", "Nota")
my_tree.column("#0", width=0, stretch=tk.NO)
my_tree.column("ID", anchor=tk.W, width=100)
my_tree.column("Sitio", anchor=tk.W, width=200)
my_tree.column("Usuario", anchor=tk.W, width=150)
my_tree.column("Contraseña", anchor=tk.W, width=150)
my_tree.column("Nota", anchor=tk.W, width=150)

my_tree.heading("ID", text="ID", anchor=tk.W)
my_tree.heading("Sitio", text="Sitio", anchor=tk.W)
my_tree.heading("Usuario", text="Usuario", anchor=tk.W)
my_tree.heading("Contraseña", text="Contraseña", anchor=tk.W)
my_tree.heading("Nota", text="Nota", anchor=tk.W)


my_tree.bind("<Double-Button-1>", seleccionar_registros)

refresh_tree()
my_tree.tag_configure('orow', background="#EEEEEE", font=('Arial bold', 15))
my_tree.grid(row=1, column=5, columnspan=4, rowspan=6, padx=15, pady=15)

root.mainloop()
