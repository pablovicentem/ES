"""Optional SSH credential storage in the macOS login keychain."""
import ctypes
import ctypes.util
import sys


class CredentialError(Exception):
    pass


class CredentialStore:
    SERVICE = b"ES Lens SSH"
    NOT_FOUND = -25300

    def __init__(self, keychain=None):
        self.available = sys.platform == "darwin"
        self.keychain = keychain
        if not self.available:
            return
        self.security = ctypes.CDLL(ctypes.util.find_library("Security"))
        self.cf = ctypes.CDLL(ctypes.util.find_library("CoreFoundation"))
        p = ctypes.c_void_p
        u = ctypes.c_uint32
        self.security.SecKeychainFindGenericPassword.argtypes = [p, u, p, u, p, ctypes.POINTER(u),
                                                                 ctypes.POINTER(p), ctypes.POINTER(p)]
        self.security.SecKeychainFindGenericPassword.restype = ctypes.c_int32
        self.security.SecKeychainAddGenericPassword.argtypes = [p, u, p, u, p, u, p, ctypes.POINTER(p)]
        self.security.SecKeychainAddGenericPassword.restype = ctypes.c_int32
        self.security.SecKeychainItemModifyAttributesAndData.argtypes = [p, p, u, p]
        self.security.SecKeychainItemModifyAttributesAndData.restype = ctypes.c_int32
        self.security.SecKeychainItemDelete.argtypes = [p]
        self.security.SecKeychainItemDelete.restype = ctypes.c_int32
        self.security.SecKeychainItemFreeContent.argtypes = [p, p]
        self.security.SecKeychainItemFreeContent.restype = ctypes.c_int32
        self.cf.CFRelease.argtypes = [p]
        self.cf.CFRelease.restype = None

    def _find(self, account: str):
        if not self.available:
            raise CredentialError("El almacén seguro solo está disponible en macOS")
        name = account.encode("utf-8")
        length, data, item = ctypes.c_uint32(), ctypes.c_void_p(), ctypes.c_void_p()
        status = self.security.SecKeychainFindGenericPassword(
            self.keychain, len(self.SERVICE), self.SERVICE, len(name), name,
            ctypes.byref(length), ctypes.byref(data), ctypes.byref(item))
        if status == self.NOT_FOUND:
            return None, None
        if status:
            raise CredentialError(f"No se pudo acceder al llavero de macOS (código {status})")
        try:
            password = ctypes.string_at(data, length.value).decode("utf-8")
        except (UnicodeDecodeError, ValueError):
            self.cf.CFRelease(item)
            raise CredentialError("La contraseña guardada en el llavero no es válida")
        finally:
            self.security.SecKeychainItemFreeContent(None, data)
        return password, item

    def get(self, account: str) -> str:
        password, item = self._find(account)
        if item:
            self.cf.CFRelease(item)
        if password is None:
            raise CredentialError("No se encontró la contraseña guardada en el llavero")
        return password

    def put(self, account: str, password: str) -> None:
        _, item = self._find(account)
        raw = password.encode("utf-8")
        if item:
            try:
                status = self.security.SecKeychainItemModifyAttributesAndData(item, None, len(raw), raw)
            finally:
                self.cf.CFRelease(item)
        else:
            name = account.encode("utf-8")
            status = self.security.SecKeychainAddGenericPassword(
                self.keychain, len(self.SERVICE), self.SERVICE, len(name), name, len(raw), raw, None)
        if status:
            raise CredentialError(f"No se pudo guardar la contraseña en el llavero (código {status})")

    def delete(self, account: str) -> None:
        _, item = self._find(account)
        if not item:
            return
        try:
            status = self.security.SecKeychainItemDelete(item)
        finally:
            self.cf.CFRelease(item)
        if status:
            raise CredentialError(f"No se pudo borrar la contraseña del llavero (código {status})")
