# ImageCrypt: cifrado y descifrado de imágenes en Java

Aplicación de escritorio en Java (JDK 21+) con Java Swing para cifrar y descifrar imágenes mediante algoritmos clásicos, simétricos y asimétricos, probando modos de operación por bloques y verificando la integridad con `SHA-256` y `HMAC-SHA256`.

## 1. Requisitos del entorno

El proyecto requiere JDK 21 o superior. Puedes comprobar la versión instalada con:

```bash
java -version
javac -version
```

### Compilación y ejecución

Desde la carpeta raíz del proyecto:

```bash
javac -encoding UTF-8 *.java
java Main
```

La interfaz usa Nimbus, incluido en el JDK, así que no requiere librerías externas.

Los archivos generados en pruebas (`*.icrypt`, `*.key`, `*_visual.png`, `imagen_descifrada*.png`) y los compilados (`*.class`) quedan excluidos en `.gitignore`.

## 2. Arquitectura del proyecto

| Archivo | Responsabilidad |
| :--- | :--- |
| `Main.java` | Ventana principal en Java Swing, flujo de carga, cifrado y descifrado, vista comparativa y ejecución en segundo plano con `SwingWorker`. |
| `Tema.java` | Apariencia de la interfaz sobre Nimbus: colores, tipografías y estilo de botones, campos, tarjetas y pestañas. |
| `VisorImagen.java` | Cada una de las tres vistas (original, cifrada, descifrada): escalado proporcional, descripción y primeros bytes. |
| `ImageManager.java` | Validación de imágenes (`BMP`, `PNG`, `JPG`, `JPEG`) por magic bytes e `ImageReader`, extracción de metadatos (dimensiones, tamaño en bytes, bytes RGBA) y conversión entre píxeles y bytes. |
| `HillManager.java` | Cifrado clásico de Hill sobre $\mathbb{Z}_{256}$ con matrices $2\times 2$, validación $\text{MCD}(\det(K), 256) = 1$, inversa modular con el algoritmo extendido de Euclides y modos `ECB`, `CBC` y `CFB`. |
| `DESManager.java` | Cifrado simétrico DES (bloques de 64 bits, clave de 56 bits más 8 bits de paridad), derivación `PBKDF2`, `HMAC-SHA256` y modos `ECB`, `CBC` y `CFB`. |
| `AESManager.java` | Cifrado simétrico AES-256 (bloques de 128 bits, 14 rondas), derivación `PBKDF2WithHmacSHA256`, `HMAC-SHA256` y modos `ECB`, `CBC` y `CFB`. |
| `RSAManager.java` | Cifrado asimétrico RSA-2048 con relleno `OAEPWithSHA-256AndMGF1Padding` y manejo de llaves `X.509` (pública) y `PKCS#8` (privada). |
| `CryptoFileManager.java` | Lectura y escritura del formato binario `.icrypt` (`ICRYPT01`), con cabecera, `salt`, `IV` y etiqueta de integridad. |
| `HashValidator.java` (módulo Persona 2) | Cálculo de `SHA-256` en hexadecimal y comparación entre la imagen original y la recuperada. |
| `InfoHashPanel.java` (módulo Persona 2) | Panel Swing con metadatos del archivo y comparación de hashes `SHA-256`. |
| `KeyPanel.java` (módulo Persona 3) | Panel Swing para generar, inspeccionar y validar llaves de Hill, DES, AES y RSA. |

## 3. Formato contenedor `.icrypt`

Al cifrar una imagen se guardan dos archivos: el binario `.icrypt`, que contiene los datos y parámetros necesarios para descifrar, y `*_visual.png`, que convierte los bytes cifrados en píxeles para observar el efecto de cada algoritmo y modo (`ECB`, `CBC` o `CFB`).

| Campo | Versión 2 (`AES`, `DES`, `HILL`) | Versión 3 (`RSA`) |
| :--- | :--- | :--- |
| Identificador mágico | `"ICRYPT01"` (8 bytes UTF-8) | `"ICRYPT01"` (8 bytes UTF-8) |
| Versión | `2` (`int`) | `3` (`int`) |
| Algoritmo | `"AES"`, `"DES"` o `"HILL"` (`UTF`) | `"RSA"` (`UTF`) |
| Modo | `"ECB"`, `"CBC"` o `"CFB"` (`UTF`) | `"DIRECTO"` (`UTF`) |
| Dimensiones | `ancho` (`int`), `alto` (`int`) | `ancho` (`int`), `alto` (`int`) |
| Salt | `16` bytes (para `PBKDF2`) | `0` bytes |
| IV | `0` (`ECB`) \| `16` (`AES`) \| `8` (`DES`) \| `2` (`HILL`) | `0` bytes |
| Datos cifrados | `longitud` (`int`) + `ciphertext` | `longitud` (`int`) + bloques RSA |
| Integridad (32 bytes) | `HMAC-SHA-256` (autenticado con clave) | `SHA-256` (checksum de integridad) |

## 4. Guía de estudio para la evaluación teórica (60%)

### 4.1. Conversión de imágenes y validación de formatos

Cada píxel se descompone en 4 canales de 8 bits (R, G, B, A), lo que produce un arreglo de `ancho × alto × 4` bytes en el rango `[0, 255]`.

Filtrar solo por extensión de archivo no alcanza porque cualquiera puede renombrar `script.txt` a `foto.png`. Por eso leemos primero los magic bytes del encabezado y confirmamos el formato con `ImageReader` en `ImageIO` para aceptar únicamente `BMP` (`42 4D`), `PNG` (`89 50 4E 47 0D 0A 1A 0A`) o `JPG/JPEG` (`FF D8 FF`). Antes de decodificar los píxeles, el lector consulta `getWidth(0)` y `getHeight(0)` para rechazar imágenes con dimensiones alteradas que causarían un `OutOfMemoryError`.

### 4.2. Cifrado de Hill

Propuesto por Lester S. Hill en 1929, cifra bloques de tamaño $k$ multiplicándolos por una matriz clave $K$ de $k \times k$ en aritmética modular $\mathbb{Z}_n$. Como aquí trabajamos con bytes, el módulo es $n = 256$ y los bloques son de $k = 2$ (matriz $2 \times 2$):

$$C \equiv K \cdot P \pmod{256} \qquad \Longleftrightarrow \qquad P \equiv K^{-1} \cdot C \pmod{256}$$

La matriz tiene inversa en $\mathbb{Z}_{256}$ si y solo si $\text{MCD}(\det(K), 256) = 1$. Como $256 = 2^8$, su único factor primo es $2$, así que la condición equivale a que $\det(K)$ sea impar.

$$K^{-1} \equiv (\det(K))^{-1} \cdot \text{adj}(K) \pmod{256}$$

El inverso modular $(\det(K))^{-1} \bmod 256$ se obtiene con el algoritmo extendido de Euclides a partir de la identidad de Bézout $ax + by = \text{MCD}(a, b) = 1$.

Al ser una transformación lineal, Hill es vulnerable a ataques de texto plano conocido: si un atacante obtiene $k$ pares de bloques planos y cifrados, puede despejar $K$ resolviendo un sistema de ecuaciones lineales en módulo 256. Además, el bloque nulo $(0,0)$ siempre produce $(0,0)$.

### 4.3. DES (Data Encryption Standard)

Adoptado por el NIST en 1977 a partir de Lucifer de IBM, DES usa una red de Feistel con bloques de 64 bits (8 bytes) y llaves de 64 bits, de los cuales 56 son clave efectiva y 8 son bits de paridad (uno por byte). Tras una permutación inicial ejecuta 16 rondas Feistel (expansión, XOR con subclave, 8 cajas S y permutación) y cierra con la permutación inversa.

En una red de Feistel, descifrar usa la misma estructura que cifrar, aplicando las 16 subclaves en orden inverso ($K_{16} \dots K_1$). Hoy DES se considera obsoleto porque su espacio de claves ($2^{56}$) cae ante fuerza bruta y su bloque de 64 bits queda expuesto a colisiones (Sweet32); además tiene llaves débiles y semi-débiles detectables en Java con `DESKeySpec.isWeak`.

### 4.4. AES (Advanced Encryption Standard)

AES (FIPS 197, 2001) nació del algoritmo Rijndael de Joan Daemen y Vincent Rijmen para sustituir a DES. Usa una red de sustitución-permutación (SPN) con bloques fijos de 128 bits ordenados como matriz de $4 \times 4$ bytes, y admite llaves de 128 bits (10 rondas), 192 bits (12 rondas) o 256 bits (14 rondas, la variante usada en este proyecto).

A diferencia de $\mathbb{Z}_{256}$, donde los números pares no tienen inverso multiplicativo, AES opera sobre el cuerpo finito $GF(2^8)$ usando polinomios sobre $GF(2)$ módulo el polinomio irreducible:

$$m(x) = x^8 + x^4 + x^3 + x + 1 \quad (\texttt{0x11B})$$

En $GF(2^8)$ sumar y restar equivalen a aplicar XOR ($\oplus$) sin acarreo, y todo byte distinto de cero tiene un único inverso multiplicativo. Cada ronda aplica cuatro transformaciones (omitiendo `MixColumns` en la última):
1. `SubBytes`: reemplaza cada byte con la S-Box (inverso en $GF(2^8)$ más transformación afín) para dar confusión.
2. `ShiftRows`: rota cíclicamente las filas de la matriz de estado para dar difusión.
3. `MixColumns`: multiplica cada columna por una matriz fija invertible en $GF(2^8)$ mediante `xtime`, mezclando bytes entre sí.
4. `AddRoundKey`: aplica XOR entre el estado y la subclave de ronda.

### 4.5. Modos de operación (`ECB`, `CBC`, `CFB`)

| Modo | Cifrado | Descifrado | Usa IV | Padding en AES/DES | Efecto visual en imágenes |
| :--- | :--- | :--- | :---: | :--- | :--- |
| `ECB` (Electronic Codebook) | $C_i = E_K(P_i)$ | $P_i = D_K(C_i)$ | No | `PKCS5Padding` | Bloques iguales producen salidas iguales; se distinguen los contornos de la imagen. |
| `CBC` (Cipher Block Chaining) | $C_i = E_K(P_i \oplus C_{i-1})$ | $P_i = D_K(C_i) \oplus C_{i-1}$ | Sí ($C_0 = \text{IV}$) | `PKCS5Padding` | Oculta patrones visuales porque cada bloque depende del bloque cifrado anterior. |
| `CFB` (Cipher Feedback) | $C_i = P_i \oplus E_K(C_{i-1})$ | $P_i = C_i \oplus E_K(C_{i-1})$ | Sí ($C_0 = \text{IV}$) | `NoPadding` (`CFB8`) | Funciona como cifrador de flujo autosincronizable y usa $E_K$ tanto para cifrar como para descifrar. |

En `HillManager`, descifrar en modo `CFB` usa la matriz directa $K$ en vez de $K^{-1}$, porque la operación $P_i = C_i \oplus E_K(C_{i-1})$ revierte el XOR aplicado al cifrar: $(P_i \oplus S_i) \oplus S_i = P_i$.

### 4.6. Derivación de llaves (`PBKDF2`), hash (`SHA-256`) y `HMAC`

`PBKDF2WithHmacSHA256` convierte una contraseña en llaves binarias usando un `salt` aleatorio de 16 bytes (que evita tablas arcoíris y produce llaves distintas aunque se repita la contraseña) y 600,000 iteraciones para encarecer ataques por fuerza bruta. De esa derivación se toman dos llaves separadas: una para cifrar y otra para calcular el `HMAC`.

`SHA-256` produce siempre un digesto de 256 bits (64 caracteres hexadecimales). Es determinista, presenta efecto avalancha y ofrece resistencia a preimagen ($2^{256}$), segunda preimagen ($2^{256}$) y colisiones ($2^{128}$ por la paradoja del cumpleaños). Un hash sin llave sirve para comprobar integridad frente a una referencia confiable, pero no autentica quién envió el archivo porque cualquiera puede modificar los datos y recalcular el hash.

`HMAC` (RFC 2104, Bellare, Canetti y Krawczyk, 1997) resuelve esa limitación combinando la llave secreta $K$ con dos pasadas anidadas de la función hash:

$$\text{HMAC}(K, M) = H\Big((K_0 \oplus \text{opad}) \,\|\, H\big((K_0 \oplus \text{ipad}) \,\|\, M\big)\Big)$$

En el proyecto seguimos el esquema Encrypt-then-MAC: primero ciframos los datos y después calculamos `HMAC-SHA256` sobre la cabecera y el texto cifrado. Al descifrar verificamos el `HMAC` antes de tocar los datos, comparando con `MessageDigest.isEqual` en tiempo constante para no filtrar información por tiempos de respuesta. A diferencia de un hash simple, un `MAC` prueba integridad y autenticación simétrica (sin no repudio, pues emisor y receptor comparten la misma llave), mientras que una firma digital usa llaves asimétricas y sí puede dar no repudio.

### 4.7. RSA

RSA basa su seguridad en la dificultad de factorizar el producto de dos primos grandes ($n = p \cdot q$, con $\phi(n) = (p-1)(q-1)$ y $e \cdot d \equiv 1 \pmod{\phi(n)}$). Se cifra con la llave pública $(e, n)$ y se descifra con la privada $(d, n)$. Aquí empleamos RSA-2048 con `OAEPWithSHA-256AndMGF1Padding`, un relleno probabilístico que evita las debilidades del RSA determinista sin padding.

El tamaño máximo de bloque plano que admite OAEP-SHA256 sobre un módulo de 2048 bits (256 bytes) es:

$$\text{Máximo plano} = 256 - 2(32) - 2 = 190 \text{ bytes}$$

Cada 190 bytes originales generan 256 bytes cifrados, lo que aumenta el tamaño cerca de un 34.7% y vuelve más alta la imagen visual de RSA. Además, ejecutar miles de exponenciaciones modulares sobre píxeles tarda mucho más que AES. Por eso en sistemas reales (como TLS o SSH) se usa cifrado híbrido: RSA protege solo una llave simétrica efímera de AES, y AES cifra el archivo completo.

### 4.8. Por qué comparamos `SHA-256` sobre píxeles RGBA y no sobre el archivo `.png`

Al abrir un archivo `BMP`, `PNG`, `JPG` o `JPEG`, Java lo decodifica en memoria a píxeles `ARGB` y al guardar la imagen recuperada vuelve a comprimirla como `PNG` con `ImageIO.write`. Aunque los píxeles sean idénticos, los encabezados y la compresión `zlib` cambian el peso del archivo en disco (y si la entrada era `JPG` o `BMP`, cambia hasta el formato contenedor). Calcular `SHA-256` sobre los bytes RGBA de la imagen original y compararlo con los bytes RGBA leídos de la imagen recuperada en disco verifica de forma exacta que ningún píxel ni canal de color sufrió alteraciones.

## 5. Comparativa de algoritmos

| Algoritmo | Tipo | Bloque | Llave | Seguridad actual | Uso habitual |
| :--- | :--- | :---: | :---: | :--- | :--- |
| `Hill` | Clásico (simétrico) | $k$ símbolos (2 bytes aquí) | Matriz $k \times k$ invertible | Inseguro (lineal) | Estudio de álgebra lineal aplicada |
| `DES` | Simétrico (Feistel) | 64 bits | 56 bits (+8 paridad) | Obsoleto (fuerza bruta) | Referencia histórica |
| `AES` | Simétrico (SPN en $GF(2^8)$) | 128 bits | 128 / 192 / 256 bits | Seguro | Cifrado de archivos, discos y comunicaciones |
| `RSA` | Asimétrico | $\le 190$ bytes (2048 + OAEP) | 2048+ bits (pública/privada) | Seguro (con OAEP/PSS) | Intercambio de llaves, firmas digitales y cifrado híbrido |
