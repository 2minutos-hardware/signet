"""Herramienta de línea de órdenes del prototipo.

    python3 -m signet <orden> ...

Papeles que simula:
    discografica   crea la clave con la que la discográfica firma lo que publica
    dispositivo    crea el "dialecto" de un dispositivo dentro de su TPM
    masterizar     cifra la canción UNA sola vez (la clave queda en el "HSM")
    vender         sella la clave de la canción para un dispositivo concreto
    reproducir     el núcleo seguro: verifica, pide la clave al TPM, descifra,
                   marca y envía a la salida de audio
    detectar       busca qué dispositivo dejó su marca en una grabación
"""
import argparse
import base64
import json
import os
import shutil
import struct
import subprocess
import sys

import numpy as np
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519

from . import audio, formato, marca, tienda
from .tpm import TPM, ErrorTPM

NIVEL_IMPLEMENTACION = "N3"          # el reproductor de Python corre en espacio de usuario
ORDEN_NIVELES = {"N3": 0, "N2": 1, "N1": 2}
MUESTRAS_POR_TRAMA = 4410            # 0,1 s a 44,1 kHz


def _guardar_json(ruta, datos):
    with open(ruta, "w") as f:
        json.dump(datos, f, indent=2, ensure_ascii=False)


def _cargar_json(ruta):
    with open(ruta) as f:
        return json.load(f)


# -- discográfica -------------------------------------------------------------
def cmd_discografica(a):
    os.makedirs(a.dir, exist_ok=True)
    priv = ed25519.Ed25519PrivateKey.generate()
    with open(os.path.join(a.dir, "firma.key"), "wb") as f:
        f.write(priv.private_bytes(serialization.Encoding.PEM,
                                   serialization.PrivateFormat.PKCS8,
                                   serialization.NoEncryption()))
    with open(os.path.join(a.dir, "firma.pub"), "wb") as f:
        f.write(priv.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo))
    # La clave RSA que firma las listas de revocaciones: los módulos llevan
    # compilada su parte pública (n2/vm/claves/tienda.pem en las pruebas).
    if a.clave_revocaciones:
        shutil.copyfile(a.clave_revocaciones, os.path.join(a.dir, "revocaciones.pem"))
    else:
        from cryptography.hazmat.primitives.asymmetric import rsa
        rsa_k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        with open(os.path.join(a.dir, "revocaciones.pem"), "wb") as f:
            f.write(rsa_k.private_bytes(serialization.Encoding.PEM,
                                        serialization.PrivateFormat.PKCS8,
                                        serialization.NoEncryption()))
    os.chmod(os.path.join(a.dir, "revocaciones.pem"), 0o600)
    print(f"Discográfica creada en {a.dir} (firma.pub es la que deben confiar los reproductores)")


def _clave_firma(dir_disco):
    with open(os.path.join(dir_disco, "firma.key"), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=None)


# -- dispositivo --------------------------------------------------------------
def cmd_dispositivo(a):
    os.makedirs(a.dir, exist_ok=True)
    TPM(a.tcti).crear_clave_dispositivo(a.dir, a.pcrs)
    with open(os.path.join(a.dir, "publica.pem"), "rb") as f:
        idd = formato.id_dispositivo(f.read())
    _guardar_json(os.path.join(a.dir, "config.json"),
                  {"nombre": a.nombre, "id": idd, "tcti": a.tcti, "pcrs": a.pcrs})
    print(f"Dispositivo '{a.nombre}' creado. ID {idd}. Clave ligada a los PCR {a.pcrs}.")


def _dispositivo(dir_disp):
    return _cargar_json(os.path.join(dir_disp, "config.json"))


# -- masterizar: se cifra una sola vez -----------------------------------------
def cmd_masterizar(a):
    pista, fr = audio.leer_wav(a.wav)
    clave = os.urandom(32)
    canales = pista.shape[1]
    pcm = audio.a_pcm(pista)
    if a.codec == "flac":
        from . import flac
        x = np.frombuffer(pcm, dtype="<i2").reshape(-1, canales)
        _, tramas_flac = flac.codificar(x, fr, MUESTRAS_POR_TRAMA, 8)
        tramas = formato.cifrar_tramas_flac(tramas_flac, clave)
    else:
        tramas = formato.cifrar_tramas(pcm, MUESTRAS_POR_TRAMA * canales * 2, clave)
    os.makedirs(os.path.join(a.salida, "hsm"), exist_ok=True)
    with open(os.path.join(a.salida, "hsm", "clave_contenido"), "wb") as f:
        f.write(clave)
    with open(os.path.join(a.salida, "tramas.bin"), "wb") as f:
        for t in tramas:
            f.write(struct.pack(">I", len(t)) + t)
    _guardar_json(os.path.join(a.salida, "master.json"), {
        "audio": {"codec": a.codec, "frecuencia": fr, "canales": canales,
                  "muestras_por_trama": MUESTRAS_POR_TRAMA, "muestras": len(pista)},
        "metadatos": {"titulo": a.titulo, "artista": a.artista},
        "reglas": {"nivel_minimo": a.nivel_minimo, "transferible": False,
                   "bluetooth": not a.sin_bluetooth},
    })
    tam = sum(len(t) for t in tramas)
    print(f"Máster cifrado ({a.codec}): {len(tramas)} tramas, {tam / 1e6:.2f} MB "
          f"({100 * tam / len(pcm):.0f} % del PCM). La clave queda solo en {a.salida}/hsm/")


def _tramas_master(dir_master):
    tramas = []
    with open(os.path.join(dir_master, "tramas.bin"), "rb") as f:
        while cab := f.read(4):
            (n,) = struct.unpack(">I", cab)
            tramas.append(f.read(n))
    return tramas


# -- vender: sellar para un dispositivo ------------------------------------------
def _vender(dir_master, dir_disco, pem, salida):
    """Sella la canción para un dispositivo. Devuelve (cabecera, licencia)."""
    master = _cargar_json(os.path.join(dir_master, "master.json"))
    with open(os.path.join(dir_master, "hsm", "clave_contenido"), "rb") as f:
        clave = f.read()
    tramas = _tramas_master(dir_master)
    cabecera = {"formato": "signet", "version": formato.VERSION, **master}
    # La lista de revocaciones vigente viaja con la compra, y las reglas exigen
    # su versión: el módulo del comprador tiene que cargarla para abrirla.
    lista = tienda.lista_actual(dir_disco)
    if lista:
        cabecera["reglas"] = {**cabecera["reglas"],
                              "revocaciones": struct.unpack(">I", lista[4:8])[0]}
        cabecera["revocaciones"] = formato.b64(lista)
    # La etiqueta OAEP liga la licencia a las reglas: si alguien las cambia en
    # la cabecera, el TPM ya no abre la licencia.
    et = formato.etiqueta(formato.reglas_binarias(cabecera, len(tramas)))
    cabecera["licencia"] = {
        "dispositivo": formato.id_dispositivo(pem),
        "esquema": "RSA-OAEP-SHA256 con etiqueta = reglas (TPM 2.0)",
        "clave_envuelta": formato.b64(formato.envolver_clave(clave, pem, et)),
        # La clave de marca del comprador, cifrada para su D (SPEC 6.4).
        "marca": formato.b64(tienda.entrega_marca(dir_disco, pem)),
    }
    # El audio cifrado NO se toca: solo se añade la licencia para este dispositivo.
    formato.escribir(salida, cabecera, tramas, _clave_firma(dir_disco))
    return cabecera, formato.unb64(cabecera["licencia"]["clave_envuelta"])


def cmd_vender(a):
    with open(a.publica, "rb") as f:
        pem = f.read()
    cabecera, licencia = _vender(a.master, a.discografica, pem, a.salida)
    print(f"Vendido a dispositivo {cabecera['licencia']['dispositivo']}: {a.salida}")
    if a.dueno:
        # La tienda apunta de quién es la compra y qué llave la tiene.
        with open(a.k, "rb") as f:
            k_pub = f.read()
        tienda.apuntar_venta(a.discografica, licencia, a.master,
                             cabecera["metadatos"]["titulo"], tienda.leer_dueno(a.dueno),
                             cabecera["licencia"]["dispositivo"], k_pub)
        print("  (apuntada en la tienda con su dueño)")


# -- la tienda: dueños, transferencias, recuperación y revocación -----------------
def _frase(a):
    if a.frase_archivo:
        with open(a.frase_archivo) as f:
            return f.read().strip()
    return a.frase


def cmd_alta_marca(a):
    with open(a.publica, "rb") as f:
        pem = f.read()
    with open(a.salida, "wb") as f:
        f.write(tienda.entrega_marca(a.discografica, pem))
    print(f"Clave de marca del dispositivo {formato.id_dispositivo(pem)}, cifrada para él: {a.salida}")


def _blob_marca(dir_disp, cab):
    """La clave de marca cifrada para este dispositivo: la de su alta
    (DIR/marca.bin) o, si no la hay, la que viene con la compra (que es para
    el dispositivo que compró). La abre el TPM o el TEE; si no es suya, no
    puede."""
    ruta = os.path.join(dir_disp, "marca.bin")
    if os.path.exists(ruta):
        with open(ruta, "rb") as f:
            return f.read()
    m = cab.get("licencia", {}).get("marca")
    return formato.unb64(m) if m else None


def cmd_dueno(a):
    frase = tienda.crear_dueno(a.dir)
    print(f"Dueño creado en {a.dir}. Frase de recuperación (apúntala en papel):")
    print(f"  {frase}")


def cmd_registrar_transferencia(a):
    with open(a.registro, "rb") as f:
        reg = f.read()
    with open(a.licencia, "rb") as f:
        lic = f.read()
    with open(a.k, "rb") as f:
        k = f.read()
    try:
        print("  ✓ " + tienda.registrar_transferencia(a.discografica, reg, lic,
                                                       tienda.leer_dueno(a.dueno), k))
    except tienda.ErrorTienda as e:
        _fallo(e)


def cmd_recuperar(a):
    try:
        dueno, suyas, vendidas = tienda.para_recuperar(a.discografica, _frase(a))
    except tienda.ErrorTienda as e:
        _fallo(e)
    print(f"  ✓ la frase es del dueño {dueno[:16]}…")
    for v in vendidas:
        print(f"  · «{v['titulo']}» no se recupera: la vendió")
    with open(a.publica, "rb") as f:
        pem = f.read()
    with open(a.k, "rb") as f:
        k_pub = f.read()
    os.makedirs(a.salida, exist_ok=True)
    nuevo = formato.id_dispositivo(pem)
    # Primero se revoca la llave vieja: así lo recuperado ya lleva la lista
    # con ella dentro, y la llave nueva no le dará nada aunque aparezca.
    viejas = {v["dispositivo"] for v in suyas} - {nuevo}
    if viejas:
        tienda.revocar(a.discografica, _clave_firma(a.discografica), dueno, viejas,
                       "recuperación: llave perdida")
        print(f"  ✓ revocada la llave vieja ({', '.join(sorted(viejas))}): la tienda lo publica")
    ventas = tienda.cargar_ventas(a.discografica)
    for v in suyas:
        ruta = os.path.join(a.salida, v["compra"] + ".signet")
        _, lic = _vender(v["master"], a.discografica, pem, ruta)
        for x in ventas:
            if x["compra"] == v["compra"]:
                x["estado"] = "recuperada"
        ventas.append({**v, "compra": tienda.id_compra(lic), "dispositivo": nuevo,
                       "k_pub": base64.b64encode(k_pub).decode(), "estado": "suya"})
        print(f"  ✓ «{v['titulo']}» recuperada para la llave nueva: {ruta}")
    tienda.guardar_ventas(a.discografica, ventas)


def cmd_revocar_llave(a):
    ventas = tienda.cargar_ventas(a.discografica)
    try:
        _, dueno = tienda._probar_identidad(_frase(a), ventas)
    except (tienda.ErrorTienda, InvalidSignature) as e:
        _fallo(e)
    if a.dispositivo not in tienda.llaves_de(ventas, dueno):
        _fallo(f"la llave {a.dispositivo} no es de ese dueño")
    tienda.revocar(a.discografica, _clave_firma(a.discografica), dueno, [a.dispositivo],
                   "robo")
    print(f"  ✓ llave {a.dispositivo} revocada por robo")


def cmd_revocaciones(a):
    with open(os.path.join(a.discografica, "firma.pub"), "rb") as f:
        pub = serialization.load_pem_public_key(f.read())
    for r in tienda.comprobar_revocaciones(a.discografica, pub):
        print(f"  {r['fecha']}  {', '.join(r['dispositivos'])}  ({r['motivo']}; firma de la tienda válida)")
    lista = tienda.lista_actual(a.discografica)
    if lista:
        version, ids = tienda.leer_lista(lista, tienda.clave_revocaciones(a.discografica).public_key())
        print(f"  Lista para los módulos (lista.sgl): n.º {version}, {len(ids)} dispositivo(s) "
              "revocado(s); va con cada compra nueva")


# -- reproducir: el núcleo seguro ----------------------------------------------
def _fallo(msg):
    print(f"  ✗ RECHAZADO: {msg}")
    sys.exit(2)


def cmd_reproducir(a):
    disp = _dispositivo(a.dispositivo)
    print(f"Reproduciendo {os.path.basename(a.archivo)} en '{disp['nombre']}' ({disp['id']})")
    try:
        cab, tramas, cuerpo, firma = formato.leer(a.archivo)
        with open(a.confianza, "rb") as f:
            formato.verificar_firma(cuerpo, firma, f.read())
    except formato.ErrorFormato as e:
        _fallo(e)
    print(f"  ✓ firma de la discográfica válida: «{cab['metadatos']['titulo']}» de {cab['metadatos']['artista']}")

    exigido = cab["reglas"]["nivel_minimo"]
    if ORDEN_NIVELES[exigido] > ORDEN_NIVELES[NIVEL_IMPLEMENTACION]:
        _fallo(f"este lanzamiento exige nivel {exigido} y este reproductor es {NIVEL_IMPLEMENTACION}")

    lic = cab["licencia"]
    if lic["dispositivo"] != disp["id"]:
        print(f"  ! la licencia es para {lic['dispositivo']}, no para este dispositivo; "
              "se intenta igualmente para demostrar que el TPM no puede abrirla")
    try:
        et = formato.etiqueta(formato.reglas_binarias(cab, len(tramas)))
        clave = TPM(disp["tcti"]).desenvolver(a.dispositivo, disp["pcrs"],
                                              formato.unb64(lic["clave_envuelta"]), et)
    except ErrorTPM as e:
        _fallo(e)
    print("  ✓ el TPM ha liberado la clave (sistema en estado correcto)")

    try:
        x = formato.descifrar_audio(cab, tramas, clave)
    except Exception:
        _fallo("una trama de audio no supera la verificación de integridad")
    pista = x.astype(np.float64) / 32768.0
    blob = _blob_marca(a.dispositivo, cab)
    if not blob:
        _fallo("este dispositivo no tiene clave de marca: hay que darlo de alta en la tienda "
               "(alta-marca)")
    try:
        w = TPM(disp["tcti"]).desenvolver(a.dispositivo, disp["pcrs"], blob, tienda.ETIQUETA_MARCA)
    except ErrorTPM as e:
        _fallo(f"la clave de marca no es de este dispositivo ({e})")
    pista = marca.incrustar(pista, w)
    print(f"  ✓ audio descifrado y marcado con el ID {disp['id']} "
          f"({len(pista) / cab['audio']['frecuencia']:.1f} s)")

    fr = cab["audio"]["frecuencia"]
    if a.sonar:
        _sonar(pista, fr)
    else:
        audio.escribir_wav(a.salida, pista, fr)
        print(f"  → salida de audio simulada: {a.salida}")


def _sonar(pista, fr):
    """Envía el audio a la tarjeta de sonido.

    Primero aplay con PCM crudo por la entrada estándar (en Ubuntu pasa por
    PipeWire igualmente). Si no está, pw-play o paplay con un WAV temporal,
    porque no aceptan PCM sin cabecera por la entrada estándar. (En N3 esto es
    inevitablemente audio en claro; en N2/N1 lo haría el núcleo seguro.)
    """
    import tempfile
    canales = str(pista.shape[1])
    if shutil.which("aplay"):
        r = subprocess.run(["aplay", "-q", "-f", "S16_LE", "-r", str(fr), "-c", canales],
                           input=audio.a_pcm(pista))
        if r.returncode == 0:
            print("  → sonado por la tarjeta de sonido (aplay)")
            return
    for prog in ("pw-play", "paplay"):
        if shutil.which(prog):
            with tempfile.NamedTemporaryFile(suffix=".wav") as tmp:
                audio.escribir_wav(tmp.name, pista, fr)
                r = subprocess.run([prog, tmp.name])
            if r.returncode == 0:
                print(f"  → sonado por la tarjeta de sonido ({prog})")
                return
    _fallo("no se ha podido sonar con aplay, pw-play ni paplay; usa -o salida.wav")


# -- inspeccionar, grabar, detectar ----------------------------------------------
def cmd_inspeccionar(a):
    cab, tramas, _, _ = formato.leer(a.archivo)
    cab = dict(cab)
    cab["licencia"] = dict(cab["licencia"], clave_envuelta=cab["licencia"]["clave_envuelta"][:24] + "…")
    print(json.dumps(cab, indent=2, ensure_ascii=False))
    print(f"tramas cifradas: {len(tramas)}; primera trama: {tramas[0][12:28].hex()}…")


def cmd_grabar(a):
    pista, fr = audio.leer_wav(a.entrada)
    audio.escribir_wav(a.salida, marca.simular_grabacion(pista, fr), fr)
    print(f"Grabación analógica simulada (retraso, volumen, filtrado, ruido): {a.salida}")


def cmd_detectar(a):
    pista, fr = audio.leer_wav(a.wav)
    # Con el original se sabe cuánto dura la canción: el desfase se busca solo ahí.
    orig = audio.leer_wav(a.original)[0] if a.original else None
    print(f"Buscando marcas en {os.path.basename(a.wav)}:")
    mejor = None
    for d in a.dispositivos:
        disp = _dispositivo(d)
        # La clave de marca de cada candidato: solo la tienda la sabe calcular.
        z, desfase = marca.puntuacion(pista, tienda.clave_marca(a.discografica, disp["id"]),
                                      muestras_cancion=None if orig is None else len(orig))
        hay = z > marca.UMBRAL
        print(f"  {disp['nombre']:<14} {disp['id']}  z = {z:6.1f}  {'← MARCA ENCONTRADA' if hay else ''}"
              + (f" (desfase {desfase / fr:.2f} s)" if hay else ""))
        if hay and (mejor is None or z > mejor[0]):
            mejor = (z, disp)
    if mejor:
        print(f"Conclusión: la grabación salió del dispositivo '{mejor[1]['nombre']}' ({mejor[1]['id']}).")
    else:
        print("Conclusión: ninguna marca conocida.")
    if a.original:
        # La marca dice que salió de un dispositivo; esto, que lo que sonó es
        # la canción (y no, por ejemplo, un FLAC mal decodificado con la marca encima).
        snr = _snr_alineado(pista, orig, fr)
        print(f"Comparada con el original: SNR = {snr:.1f} dB "
              + ("(es la canción, con la marca)" if snr > 15 else "‼ NO ES LA CANCIÓN"))


def _snr_alineado(pista, orig, fr):
    """SNR de `pista` respecto a `orig`, tras alinearlas (correlación por FFT,
    hasta 2 s de desfase en cualquier sentido)."""
    x, y = orig[:, 0], pista[:, 0]
    n = 1 << int(np.ceil(np.log2(len(x) + len(y))))
    c = np.fft.irfft(np.fft.rfft(y, n) * np.conj(np.fft.rfft(x, n)), n)
    c = np.concatenate([c[n - 2 * fr:], c[:2 * fr]])   # desfases de -2 s a +2 s
    d = int(np.argmax(c)) - 2 * fr
    if d >= 0:
        o, p = orig, pista[d:]
    else:
        o, p = orig[-d:], pista
    m = min(len(o), len(p))
    if m < len(orig) // 2:
        return -99.0
    o, p = o[:m], p[:m, :orig.shape[1]]
    return float(10 * np.log10(np.sum(o ** 2) / max(np.sum((o - p) ** 2), 1e-12)))


def cmd_pcr(a):
    disp = _dispositivo(a.dispositivo)
    t = TPM(disp["tcti"])
    if a.accion == "alterar":
        t.pcr_extender(a.indice, "sistema-modificado")
        print(f"PCR {a.indice} alterado (simula un cambio en el sistema medido)")
    else:
        t.pcr_reiniciar(a.indice)
        print(f"PCR {a.indice} restaurado")


def cmd_cancion(a):
    audio.escribir_wav(a.salida, audio.cancion_demo(), 44100)
    print(f"Canción de prueba creada: {a.salida}")


# -- N2: el módulo de kernel /dev/signet ----------------------------------------
_BLOBS_N2 = ("d_pub", "d_priv", "k_pub", "k_priv", "o_pub", "o_priv")


def _leer_blob(dir_disp, nombre):
    with open(os.path.join(dir_disp, nombre.replace("_", ".")), "rb") as f:
        return f.read()


def _modulo():
    from .n2 import ErrorModulo, Modulo
    try:
        return Modulo()
    except ErrorModulo as e:
        _fallo(e)


def cmd_n1_dispositivo(a):
    """Registra un dispositivo N1 a partir del módulo público que dio la TA."""
    with open(os.path.join(a.dir, "modulo.bin"), "rb") as f:
        pem = formato.publica_pem_de_modulo(f.read())
    with open(os.path.join(a.dir, "publica.pem"), "wb") as f:
        f.write(pem)
    idd = formato.id_dispositivo(pem)
    _guardar_json(os.path.join(a.dir, "config.json"),
                  {"nombre": a.nombre, "id": idd, "nivel": "N1"})
    print(f"Dispositivo N1 '{a.nombre}': ID {idd} (la clave privada está en el TEE)")


def cmd_n1_preparar(a):
    """Verifica el archivo y lo separa en lo que el cliente N1 envía a la TA."""
    try:
        cab, tramas, cuerpo, firma = formato.leer(a.archivo)
        with open(a.confianza, "rb") as f:
            formato.verificar_firma(cuerpo, firma, f.read())
    except formato.ErrorFormato as e:
        _fallo(e)
    os.makedirs(a.dir, exist_ok=True)
    with open(os.path.join(a.dir, "licencia.bin"), "wb") as f:
        f.write(formato.unb64(cab["licencia"]["clave_envuelta"]))
    with open(os.path.join(a.dir, "reglas.bin"), "wb") as f:
        f.write(formato.reglas_binarias(cab, len(tramas)))
    with open(os.path.join(a.dir, "marca.bin"), "wb") as f:
        f.write(formato.unb64(cab["licencia"]["marca"]))
    with open(os.path.join(a.dir, "tramas.bin"), "wb") as f:
        for t in tramas:
            f.write(struct.pack(">I", len(t)) + t)
    print(f"«{cab['metadatos']['titulo']}» (firma válida, exige {cab['reglas']['nivel_minimo']}) "
          f"preparada en {a.dir}: {len(tramas)} tramas cifradas")


def cmd_n2_estado(a):
    e = _modulo().estado()
    print(f"nivel efectivo {e['nivel']}; secreto "
          f"{'cargado (aprobación de la versión %d)' % e['version'] if e['secreto_cargado'] else 'NO cargado'}; "
          f"fase {'cerrada' if e['cerrado'] else 'abierta'}")


def cmd_n2_aprovisionar(a):
    from .n2 import ErrorModulo
    m = _modulo()
    try:
        blobs = m.aprovisionar()
    except ErrorModulo as e:
        _fallo(e)
    os.makedirs(a.dir, exist_ok=True)
    for n in _BLOBS_N2:
        with open(os.path.join(a.dir, n.replace("_", ".")), "wb") as f:
            f.write(blobs[n])
    pem = formato.publica_pem_de_tpm(blobs["d_pub"])
    with open(os.path.join(a.dir, "publica.pem"), "wb") as f:
        f.write(pem)
    idd = formato.id_dispositivo(pem)
    _guardar_json(os.path.join(a.dir, "config.json"),
                  {"nombre": a.nombre, "id": idd, "nivel": "N2"})
    print(f"Dispositivo N2 '{a.nombre}' creado por el módulo. ID {idd}.")
    print("  El secreto S solo existe en el kernel; aquí solo hay blobs cifrados por el TPM.")
    if a.cerrar:
        m.cerrar_fase()
        print(f"  {m.estado()['motivo']}")


def cmd_n2_dispositivo(a):
    """Registra el dispositivo N2 que creó signet-arranque (desde d.pub)."""
    pem = formato.publica_pem_de_tpm(_leer_blob(a.dir, "d_pub"))
    with open(os.path.join(a.dir, "publica.pem"), "wb") as f:
        f.write(pem)
    idd = formato.id_dispositivo(pem)
    _guardar_json(os.path.join(a.dir, "config.json"),
                  {"nombre": a.nombre, "id": idd, "nivel": "N2"})
    print(f"Dispositivo N2 '{a.nombre}': ID {idd} (S solo existe en el kernel)")


def cmd_n2_arrancar(a):
    """Lo que hace signet-arranque en el initramfs, desde Python (para probar)."""
    from .n2 import ErrorModulo, leer_blobs
    m = _modulo()
    cargado = False
    try:
        m.entrar_fase()
    except ErrorModulo as e:
        print(f"  ✗ {e}")
    blobs = leer_blobs(a.dir)
    dir_l = os.path.join(a.dir, "locales")
    for nombre in sorted(os.listdir(dir_l)) if os.path.isdir(dir_l) else []:
        with open(os.path.join(dir_l, nombre), "rb") as f:
            local = f.read()
        try:
            m.cargar(blobs, local)
            print(f"  ✓ {m.estado()['motivo']} ({nombre})")
            cargado = True
            break
        except ErrorModulo as e:
            print(f"    {nombre}: {e}")
    if not cargado:
        print("  ✗ no se ha podido cargar el secreto")
    # Se cierra siempre: si no, otro proceso podría desprecintar S después.
    m.cerrar_fase()
    print(f"  ✓ {m.estado()['motivo']}")
    if not cargado:
        sys.exit(2)


def cmd_n2_convertir(a):
    """Aprobar una UKI nueva con el sistema arrancado (S en el kernel)."""
    from .n2 import ErrorModulo, leer_blobs
    m = _modulo()
    with open(a.aprobacion, "rb") as f:
        aprobacion = f.read()
    try:
        local = m.convertir(leer_blobs(a.dir), aprobacion)
    except ErrorModulo as e:
        _fallo(e)
    os.makedirs(os.path.join(a.dir, "locales"), exist_ok=True)
    destino = os.path.join(a.dir, "locales", os.path.basename(a.aprobacion) + ".apl")
    with open(destino, "wb") as f:
        f.write(local)
    print(f"  ✓ {m.estado()['motivo']} -> {destino}")


def cmd_n2_revocar(a):
    from .n2 import ErrorModulo
    m = _modulo()
    with open(a.revocacion, "rb") as f:
        rev = f.read()
    try:
        m.revocar(rev)
    except ErrorModulo as e:
        _fallo(e)
    print(f"  ✓ {m.estado()['motivo']}")


def _lista_mas_nueva(dir_disp, cab):
    """La lista de revocaciones más nueva entre la que viene con la compra y la
    que guarda el dispositivo (DIR/lista.sgl), que pasa a ser esa. El módulo
    no acepta una más vieja que la que ya ha visto, así que una compra antigua
    (con una lista antigua) se abre con la guardada. La firma la comprueba el
    módulo."""
    ruta = os.path.join(dir_disp, "lista.sgl")
    candidatas, guardada = [], None
    if os.path.exists(ruta):
        with open(ruta, "rb") as f:
            guardada = f.read()
        candidatas.append(guardada)
    if "revocaciones" in cab:
        candidatas.append(formato.unb64(cab["revocaciones"]))
    candidatas = [b for b in candidatas if len(b) >= 12 and b[:4] == b"SGD1"]
    if not candidatas:
        return None
    mejor = max(candidatas, key=lambda b: struct.unpack(">I", b[4:8])[0])
    if guardada != mejor:
        with open(ruta, "wb") as f:
            f.write(mejor)
    return mejor


def _conectar_l2cap(destino):
    """DIRECCIÓN/PSM (por ejemplo 00:11:22:33:44:55/25) -> socket L2CAP conectado."""
    import socket
    direccion, _, psm = destino.partition("/")
    s = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_SEQPACKET, socket.BTPROTO_L2CAP)
    try:
        s.connect((direccion, int(psm or "25", 0)))
    except OSError as e:
        _fallo(f"no se ha podido conectar por L2CAP con {destino}: {e}")
    print(f"  ✓ canal L2CAP con {destino}")
    return s


def cmd_n2_reproducir(a):
    from .n2 import ErrorModulo
    disp = _dispositivo(a.dispositivo)
    print(f"Reproduciendo {os.path.basename(a.archivo)} en '{disp['nombre']}' ({disp['id']}) con signet.ko")
    try:
        cab, tramas, cuerpo, firma = formato.leer(a.archivo)
        with open(a.confianza, "rb") as f:
            formato.verificar_firma(cuerpo, firma, f.read())
    except formato.ErrorFormato as e:
        _fallo(e)
    print(f"  ✓ firma de la discográfica válida: «{cab['metadatos']['titulo']}» de {cab['metadatos']['artista']}")
    from .reserva import ErrorReserva, Reserva
    m = _modulo()
    try:
        # Con --licencia, la copia hecha para este dispositivo al emparejarlo
        # (la del archivo es para el dispositivo que lo compró).
        licencia = (open(a.licencia, "rb").read() if a.licencia
                    else formato.unb64(cab["licencia"]["clave_envuelta"]))
        lista = _lista_mas_nueva(a.dispositivo, cab)
        if lista:
            m.cargar_revocaciones(lista)
            print(f"  ✓ {m.estado()['motivo']}")
        # Bluetooth: un canal L2CAP conectado, que se le da al módulo (él
        # codifica SBC y envía los paquetes). En A2DP de verdad, el canal lo da
        # BlueZ (MediaTransport1.Acquire); --l2cap conecta uno directamente.
        canal = _conectar_l2cap(a.l2cap) if a.l2cap else None
        # En un escritorio, PipeWire tiene la tarjeta: se le pide mientras
        # suena (reserva de dispositivos por D-Bus) y se le devuelve al final.
        with Reserva(-1 if canal else a.tarjeta) as r:
            if r.tenia:
                print(f"  ✓ {r.tenia} ha soltado la tarjeta {a.tarjeta} mientras suena")
            try:
                m.abrir(_leer_blob(a.dispositivo, "d_pub"), _leer_blob(a.dispositivo, "d_priv"),
                        licencia,
                        formato.reglas_binarias(cab, len(tramas)), a.tarjeta, a.disp,
                        bt_fd=canal.fileno() if canal else -1,
                        marca=_blob_marca(a.dispositivo, cab) or b"")
                print(f"  ✓ el módulo ha abierto la canción: {m.estado()['motivo']}")
                for t in tramas:
                    m.escribir_trama(t)
                print(f"  → {len(tramas)} tramas enviadas cifradas al kernel; el audio en claro "
                      "no ha salido de él")
            finally:
                # Vacía la cola de la tarjeta y la cierra, antes de devolverla.
                m.cerrar_descriptor()
    except ErrorModulo as e:
        _fallo(e)
    except ErrorReserva as e:
        _fallo(e)


def main():
    p = argparse.ArgumentParser(prog="signet", description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    s = p.add_subparsers(dest="orden", required=True)

    x = s.add_parser("discografica"); x.add_argument("dir")
    x.add_argument("--clave-revocaciones", help="RSA-2048 (PEM) para firmar las listas de "
                   "revocaciones: la que llevan compilada los módulos; si no, una nueva")
    x.set_defaults(f=cmd_discografica)

    x = s.add_parser("dispositivo"); x.add_argument("dir")
    x.add_argument("--nombre", required=True)
    x.add_argument("--tcti", default="device:/dev/tpmrm0")
    x.add_argument("--pcrs", default="sha256:7,23",
                   help="PCR a los que se liga la clave (7 = Secure Boot, 23 = demo)")
    x.set_defaults(f=cmd_dispositivo)

    x = s.add_parser("masterizar"); x.add_argument("wav")
    x.add_argument("-o", "--salida", required=True)
    x.add_argument("--titulo", default="Canción de prueba")
    x.add_argument("--artista", default="Artista de prueba")
    x.add_argument("--nivel-minimo", default="N3", choices=list(ORDEN_NIVELES))
    x.add_argument("--sin-bluetooth", action="store_true",
                   help="el lanzamiento no puede sonar por Bluetooth (reglas)")
    x.add_argument("--codec", default="flac", choices=list(formato.CODECS),
                   help="flac (sin pérdidas, cifrado selectivo; por defecto) o pcm_s16le")
    x.set_defaults(f=cmd_masterizar)

    x = s.add_parser("alta-marca", help="la clave de marca de un dispositivo, cifrada para él")
    x.add_argument("--discografica", required=True)
    x.add_argument("--publica", required=True, help="publica.pem del dispositivo")
    x.add_argument("-o", "--salida", required=True, help="normalmente DIR_DEL_DISPOSITIVO/marca.bin")
    x.set_defaults(f=cmd_alta_marca)

    x = s.add_parser("vender"); x.add_argument("master")
    x.add_argument("--discografica", required=True)
    x.add_argument("--publica", required=True, help="publica.pem del dispositivo comprador")
    x.add_argument("-o", "--salida", required=True)
    x.add_argument("--dueno", help="directorio del dueño: la tienda apunta la compra a su nombre")
    x.add_argument("--k", help="k.pub de la llave compradora (para sus registros de transferencia)")
    x.set_defaults(f=cmd_vender)

    x = s.add_parser("dueno", help="crear la identidad de un dueño y su frase de recuperación")
    x.add_argument("dir")
    x.set_defaults(f=cmd_dueno)

    x = s.add_parser("registrar-transferencia",
                     help="la tienda apunta una venta entre llaves (con el registro firmado)")
    x.add_argument("registro")
    x.add_argument("--discografica", required=True)
    x.add_argument("--licencia", required=True, help="la licencia que recibió el comprador")
    x.add_argument("--dueno", required=True, help="directorio del nuevo dueño")
    x.add_argument("--k", required=True, help="k.pub de la llave del comprador")
    x.set_defaults(f=cmd_registrar_transferencia)

    for nombre, ayuda, fn in (("recuperar", "recuperar las compras en una llave nueva", cmd_recuperar),
                              ("revocar-llave", "revocar una llave robada", cmd_revocar_llave)):
        x = s.add_parser(nombre, help=ayuda)
        x.add_argument("--discografica", required=True)
        g = x.add_mutually_exclusive_group(required=True)
        g.add_argument("--frase")
        g.add_argument("--frase-archivo")
        if nombre == "recuperar":
            x.add_argument("--publica", required=True, help="publica.pem de la llave nueva")
            x.add_argument("--k", required=True, help="k.pub de la llave nueva")
            x.add_argument("-o", "--salida", required=True)
        else:
            x.add_argument("--dispositivo", required=True, help="ID de la llave robada")
        x.set_defaults(f=fn)

    x = s.add_parser("revocaciones", help="las revocaciones publicadas por la tienda")
    x.add_argument("--discografica", required=True)
    x.set_defaults(f=cmd_revocaciones)

    x = s.add_parser("reproducir"); x.add_argument("archivo")
    x.add_argument("--dispositivo", required=True)
    x.add_argument("--confianza", required=True, help="firma.pub de la discográfica")
    g = x.add_mutually_exclusive_group(required=True)
    g.add_argument("-o", "--salida"); g.add_argument("--sonar", action="store_true")
    x.set_defaults(f=cmd_reproducir)

    x = s.add_parser("inspeccionar"); x.add_argument("archivo"); x.set_defaults(f=cmd_inspeccionar)

    x = s.add_parser("grabar"); x.add_argument("entrada"); x.add_argument("salida")
    x.set_defaults(f=cmd_grabar)

    x = s.add_parser("detectar"); x.add_argument("wav")
    x.add_argument("--dispositivos", nargs="+", required=True)
    x.add_argument("--discografica", required=True,
                   help="la tienda: su secreto de marca da la clave de cada dispositivo")
    x.add_argument("--original", help="WAV original: comprueba además que lo que sonó es la canción")
    x.set_defaults(f=cmd_detectar)

    x = s.add_parser("pcr"); x.add_argument("accion", choices=["alterar", "restaurar"])
    x.add_argument("--dispositivo", required=True); x.add_argument("--indice", type=int, default=23)
    x.set_defaults(f=cmd_pcr)

    x = s.add_parser("cancion-demo"); x.add_argument("salida"); x.set_defaults(f=cmd_cancion)

    x = s.add_parser("n1-dispositivo", help="registrar un dispositivo N1 (desde modulo.bin)")
    x.add_argument("dir"); x.add_argument("--nombre", required=True)
    x.set_defaults(f=cmd_n1_dispositivo)

    x = s.add_parser("n1-preparar", help="separar un .signet para el cliente N1")
    x.add_argument("archivo"); x.add_argument("dir")
    x.add_argument("--confianza", required=True, help="firma.pub de la discográfica")
    x.set_defaults(f=cmd_n1_preparar)

    x = s.add_parser("n2-estado", help="estado del módulo /dev/signet")
    x.set_defaults(f=cmd_n2_estado)

    x = s.add_parser("n2-aprovisionar", help="el módulo crea el dispositivo N2 (antes de cerrar)")
    x.add_argument("dir"); x.add_argument("--nombre", required=True)
    x.add_argument("--cerrar", action="store_true", help="cerrar la fase después")
    x.set_defaults(f=cmd_n2_aprovisionar)

    x = s.add_parser("n2-arrancar", help="cargar el secreto y cerrar la fase (initramfs)")
    x.add_argument("dir"); x.set_defaults(f=cmd_n2_arrancar)

    x = s.add_parser("n2-convertir", help="aprobar una UKI nueva (aprobación de la autoridad)")
    x.add_argument("dir"); x.add_argument("aprobacion"); x.set_defaults(f=cmd_n2_convertir)

    x = s.add_parser("n2-revocar", help="aplicar una revocación de la autoridad")
    x.add_argument("revocacion"); x.set_defaults(f=cmd_n2_revocar)

    x = s.add_parser("n2-dispositivo", help="registrar el dispositivo N2 creado al arrancar")
    x.add_argument("dir"); x.add_argument("--nombre", required=True)
    x.set_defaults(f=cmd_n2_dispositivo)

    x = s.add_parser("n2-reproducir", help="reproducir a través de signet.ko")
    x.add_argument("archivo")
    x.add_argument("--dispositivo", required=True)
    x.add_argument("--confianza", required=True, help="firma.pub de la discográfica")
    x.add_argument("--tarjeta", type=int, default=0)
    x.add_argument("--disp", type=int, default=0)
    x.add_argument("--licencia", help="copia de la licencia para este dispositivo (emparejado)")
    x.add_argument("--l2cap", help="suena por Bluetooth: DIRECCIÓN/PSM de un canal L2CAP "
                   "(el módulo codifica SBC y envía los paquetes A2DP)")
    x.set_defaults(f=cmd_n2_reproducir)

    a = p.parse_args()
    try:
        a.f(a)
    except ErrorTPM as e:
        msg = str(e)
        if "Permission denied" in msg:
            print("ERROR: sin permiso para abrir el TPM. Añadid vuestro usuario al grupo tss:\n"
                  "  sudo usermod -aG tss $USER && newgrp tss", file=sys.stderr)
        else:
            print(f"ERROR del TPM: {msg.splitlines()[-1] if msg else msg}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
