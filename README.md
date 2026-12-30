# cripto-missoes

Algoritmos de criptografia implementados em Python, só com a biblioteca padrão. O programa é um menu de terminal em que cada demonstração roda com um exemplo pronto ou com valores digitados por você.

As missões acompanham uma empresa fictícia, a TechSecure, que precisa proteger seus documentos.

| Missão | Conteúdo |
|---|---|
| 1. Teoria dos números | aritmética modular, MDC, Euclides estendido, inverso multiplicativo, primos, φ de Euler, exponenciação modular, teorema chinês do resto |
| 2. Criptografia clássica | César, afim, substituição, Vigenère, Hill, transposição e cifras de fluxo; ataques por força bruta e análise de frequência |
| 3. Criptografia simétrica | DES, RC5 e AES; modos ECB, CBC e CTR; cifragem de arquivos; troca de chaves com Diffie-Hellman e RSA |
| 6. Assinatura digital | SHA-1, SHA-256, RSA e DSA; falsificação de RSA, recuperação da chave DSA com `k` repetido e colisão em hash truncado |

## Como rodar

Requer Python 3. Não há dependências para instalar.

```bash
git clone https://github.com/liassuo/cripto-missoes.git
cd cripto-missoes
python main.py
```

Também dá para abrir uma demonstração direto:

```bash
python missao3/demos/demo_03_aes.py
```

## Organização

Cada missão tem um pacote `securedocs_*` com os algoritmos e uma pasta `demos/` com as demonstrações. Para ler o código, bons pontos de partida são [`aes.py`](missao3/securedocs_simetrica/aes.py) e [`ataques.py`](missao6/securedocs_assinatura/ataques.py).

## Aviso

O código é didático. Não use para proteger dados reais: ele não tem defesa contra ataques de canal lateral nem passou por auditoria.

## Autores

Luiz Iassuo e Daniel Ribeiro de Brito.
