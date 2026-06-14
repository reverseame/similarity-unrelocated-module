import time

PAGE_SIZE = 4096

# Similarity-digest backends are optional. TLSH is the default algorithm and
# is provided by the standalone ``tlsh`` module (preferred) or ``fuzzyhashlib``.
# ssdeep and SDhash are only required when those algorithms are requested.
try:
    import tlsh as _tlsh
except ImportError:
    _tlsh = None

try:
    import fuzzyhashlib
except ImportError:
    fuzzyhashlib = None

try:
    import ssdeep as _ssdeep
except ImportError:
    _ssdeep = None


def _as_bytes(data):
    """Similarity-digest libraries operate on bytes under Python 3."""
    if isinstance(data, str):
        return data.encode('latin-1')
    return bytes(data)


def valid_page(page):
    for byte in page:
        # Iterating bytes yields ints in Python 3; be tolerant of str too.
        if (byte if isinstance(byte, int) else ord(byte)) != 0:
            return True
    return False


class SSDeep:

    def __init__(self):
        if _ssdeep is None:
            raise RuntimeError("The 'ssdeep' module is not installed; the ssdeep algorithm is unavailable.")

    def get_algorithm(self):
        return 'SSDeep'

    def calculate(self, data):
        result = _ssdeep.hash(_as_bytes(data))
        return '-' if result == '3::' else result

    def compare(self, hash1, hash2):
        if hash1 == '-' or hash2 == '-':
            return '-'
        try:
            return _ssdeep.compare(hash1, hash2)
        except _ssdeep.InternalError:
            return '-'


class SDHash:

    def __init__(self):
        if fuzzyhashlib is None:
            raise RuntimeError("The 'fuzzyhashlib' module is not installed; the sdhash algorithm is unavailable.")

    def get_algorithm(self):
        return 'SDHash'

    def calculate(self, data):
        try:
            return fuzzyhashlib.sdhash(_as_bytes(data)).hexdigest().strip()
        except ValueError:
            return '-'

    def compare(self, hash1, hash2):
        if hash1 == '-' or hash2 == '-':
            return '-'
        return fuzzyhashlib.sdhash(hash=hash1) - fuzzyhashlib.sdhash(hash=hash2)


class TLSH:

    def __init__(self):
        if _tlsh is None and fuzzyhashlib is None:
            raise RuntimeError("Neither 'tlsh' nor 'fuzzyhashlib' is installed; the tlsh algorithm is unavailable.")

    def get_algorithm(self):
        return 'TLSH'

    def calculate(self, data):
        data = _as_bytes(data)
        try:
            if _tlsh is not None:
                # tlsh needs >= 50 bytes and some variance, else returns ''/'TNULL'.
                digest = _tlsh.hash(data)
                return digest if digest and digest != 'TNULL' else '-'
            return fuzzyhashlib.tlsh(data).hexdigest().strip()
        except (ValueError, TypeError):
            return '-'

    def compare(self, hash1, hash2):
        if hash1 == '-' or hash2 == '-':
            return '-'
        if _tlsh is not None:
            return _tlsh.diff(hash1, hash2)
        return fuzzyhashlib.tlsh(hash=hash1).diff(fuzzyhashlib.tlsh(hash=hash2))


class HashEngine:
    algorithms = {'ssdeep': SSDeep, 'sdhash': SDHash, 'tlsh': TLSH}
    default_algorithms = 'tlsh'

    def __init__(self, algorithm):
        self.engine = self.resolve_engine(algorithm.lower())

    def resolve_engine(self, algorithm):
        engine_cls = self.algorithms.get(algorithm)
        if engine_cls is None:
            raise RuntimeError('Invalid Similarity Digest Algorithm: {}'.format(algorithm))
        return engine_cls()

    def get_algorithm(self):
        return self.engine.get_algorithm()

    @classmethod
    def get_algorithms(cls):
        return list(HashEngine.algorithms.keys())

    def calculate(self, file=None, data=None, valid_pages=None):
        if file:
            with open(file, 'rb') as f:
                data = f.read()

        hash = []
        hashing_time = []

        num_pages = 0
        num_valid_pages = 0

        if valid_pages is None:
            valid_pages = [valid_page(data[page_index:page_index + PAGE_SIZE]) for page_index in range(0, len(data), PAGE_SIZE)]

        for page_index, valid in zip(range(0, len(data), PAGE_SIZE), valid_pages):
            num_pages += 1
            if valid:
                start = time.time()
                hash.append(self.engine.calculate(data[page_index:page_index + PAGE_SIZE]))
                end = time.time()
                num_valid_pages += 1

                hashing_time.append('{0:.20f}'.format(end - start))
            else:
                hash.append('*')
                hashing_time.append('*')

        return num_pages, num_valid_pages, hashing_time, hash

    def compare(self, hash1, hash2):
        return self.engine.compare(hash1, hash2)
