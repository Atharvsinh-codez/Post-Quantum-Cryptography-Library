# pqckit for Python

```bash
pip install pqckit
```

```python
from pqckit import PQC

public_key, private_key = PQC.generate_key_pair()
encrypted = PQC.encrypt("Hello, World!", public_key)
print(PQC.decrypt(encrypted, private_key))
```

Full documentation: https://github.com/Atharvsinh-codez/Post-Quantum-Cryptography-Library
