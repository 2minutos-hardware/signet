"""Acceso al TPM 2.0 mediante tpm2-tools.

Funciona igual con el TPM real (/dev/tpmrm0) que con uno simulado (swtpm).
Solo cambia el TCTI:
    real:      device:/dev/tpmrm0
    simulado:  swtpm:host=127.0.0.1,port=2321

Nada se guarda de forma persistente en el TPM: la clave primaria se regenera
cada vez (es determinista a partir de la semilla del TPM) y la clave del
dispositivo se guarda fuera, en un blob que solo ESTE TPM puede cargar.
"""
import os
import subprocess
import tempfile


class ErrorTPM(Exception):
    pass


class TPM:
    def __init__(self, tcti: str):
        self.tcti = tcti
        self.env = dict(os.environ, TPM2TOOLS_TCTI=tcti)

    # -- utilidades ---------------------------------------------------------
    def _run(self, *args, vaciar=True):
        r = subprocess.run(args, env=self.env, capture_output=True)
        if vaciar:
            self._vaciar()
        if r.returncode != 0:
            raise ErrorTPM(r.stderr.decode(errors="replace").strip())
        return r.stdout

    def _vaciar(self):
        """Libera objetos y sesiones temporales.

        Con /dev/tpmrm0 lo hace el kernel; con swtpm (sin gestor de recursos)
        hay que hacerlo a mano o el TPM se queda sin memoria.
        """
        for f in ("-t", "-s"):
            subprocess.run(["tpm2_flushcontext", f], env=self.env,
                           capture_output=True)

    def _primaria(self, d):
        ctx = os.path.join(d, "primaria.ctx")
        self._run("tpm2_createprimary", "-Q", "-C", "o", "-g", "sha256",
                  "-G", "ecc", "-c", ctx)
        return ctx

    # -- clave del dispositivo (el "dialecto") -------------------------------
    def crear_clave_dispositivo(self, destino: str, pcrs: str):
        """Crea una clave RSA dentro del TPM, usable solo si los PCR coinciden.

        La parte privada nunca sale del TPM en claro: key.priv va cifrado con
        la clave primaria de este TPM concreto.
        """
        with tempfile.TemporaryDirectory() as d:
            prim = self._primaria(d)
            politica = os.path.join(d, "pcr.policy")
            self._run("tpm2_createpolicy", "-Q", "--policy-pcr", "-l", pcrs,
                      "-L", politica)
            pub = os.path.join(destino, "clave.pub")
            priv = os.path.join(destino, "clave.priv")
            # Sin "userwithauth": la clave SOLO se puede usar con la política PCR.
            self._run("tpm2_create", "-Q", "-C", prim, "-G", "rsa2048:null",
                      "-a", "fixedtpm|fixedparent|sensitivedataorigin|decrypt",
                      "-L", politica, "-u", pub, "-r", priv)
            ctx = self._cargar(d, prim, destino)
            pem = os.path.join(destino, "publica.pem")
            self._run("tpm2_readpublic", "-Q", "-c", ctx, "-f", "pem", "-o", pem)

    def _cargar(self, d, prim, origen):
        ctx = os.path.join(d, "clave.ctx")
        try:
            self._run("tpm2_load", "-Q", "-C", prim,
                      "-u", os.path.join(origen, "clave.pub"),
                      "-r", os.path.join(origen, "clave.priv"), "-c", ctx)
        except ErrorTPM as e:
            motivo = ("comprobación de integridad fallida"
                      if "integrity" in str(e) else str(e).splitlines()[-1])
            raise ErrorTPM("este TPM no puede cargar la clave del dispositivo: "
                           f"pertenece a otro TPM ({motivo})")
        return ctx

    def desenvolver(self, origen: str, pcrs: str, envuelta: bytes,
                    etiqueta: bytes) -> bytes:
        """Pide al TPM que descifre la clave de la canción.

        El TPM solo lo hace si el estado actual de los PCR coincide con el
        que quedó fijado al crear la clave del dispositivo, y si la etiqueta
        OAEP (las reglas) es la que usó la tienda. tpm2_rsadecrypt añade él
        mismo el byte cero final de la etiqueta.
        """
        if not etiqueta.endswith(b"\0"):
            raise ValueError("la etiqueta OAEP debe acabar en byte cero")
        with tempfile.TemporaryDirectory() as d:
            prim = self._primaria(d)
            ctx = self._cargar(d, prim, origen)
            entrada = os.path.join(d, "envuelta")
            salida = os.path.join(d, "clave")
            sesion = os.path.join(d, "sesion.ctx")
            with open(entrada, "wb") as f:
                f.write(envuelta)
            try:
                self._run("tpm2_startauthsession", "-Q", "--policy-session",
                          "-S", sesion, vaciar=False)
                self._run("tpm2_policypcr", "-Q", "-S", sesion, "-l", pcrs,
                          vaciar=False)
                self._run("tpm2_rsadecrypt", "-c", ctx, "-s", "oaep",
                          "-l", etiqueta[:-1].decode(),
                          "-p", "session:" + sesion, "-o", salida, entrada,
                          vaciar=False)
            except ErrorTPM as e:
                msg = str(e).lower()
                if "policy" in msg or "0x99d" in msg:
                    raise ErrorTPM("el TPM se niega: el estado del sistema "
                                   "(PCR) no coincide con el sellado")
                raise ErrorTPM("el TPM no puede abrir la licencia: no es para "
                               "este dispositivo")
            finally:
                self._vaciar()
            with open(salida, "rb") as f:
                return f.read()

    # -- PCR (solo para la demostración) -------------------------------------
    def pcr_leer(self, pcrs: str) -> str:
        return self._run("tpm2_pcrread", pcrs).decode()

    def pcr_extender(self, indice: int, texto: str):
        import hashlib
        h = hashlib.sha256(texto.encode()).hexdigest()
        self._run("tpm2_pcrextend", f"{indice}:sha256={h}")

    def pcr_reiniciar(self, indice: int):
        self._run("tpm2_pcrreset", str(indice))
