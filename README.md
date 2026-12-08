# TLS Scope

Un petit inspecteur HTTPS pour lire ce qui se passe **pendant** une négociation TLS.
Il ne fait aucune requête HTTP et ne suit aucune redirection.

```text
+--------------------------------------------------------------------------------+
| TLS SCOPE  /  L'inspecteur de poignees de main HTTPS                           |
| example.com:443  |  OpenSSL 3.5                                                |
|                                                                                |
| [01  /  NEGOCIE]                                                               |
| >> TLS 1.3 / echange de cles post-quantique hybride                            |
| Suite                TLS_AES_128_GCM_SHA256                                    |
| Chiffrement AEAD     AES_128_GCM                                               |
| Hachage HKDF         SHA256                                                    |
| Echange de cles      X25519MLKEM768                                            |
| Signature TLS        rsa_pss_rsae_sha256                                       |
| ALPN                 h2                                                        |
| Certificat           chaine et identite verifiees                              |
+--------------------------------------------------------------------------------+
```

*Extrait illustratif, pas une mesure d'un site réel.*

## Démarrage

Python 3.9 ou plus récent et le **binaire** OpenSSL 3.x ou ultérieur.
Aucun paquet Python à installer. Pour mesurer les groupes ML-KEM standardisés,
utiliser **OpenSSL 3.5+**. C'est l'OpenSSL lancé par le script qui compte, pas
la version avec laquelle Python a été compilé.

```sh
python3 tls_scope.py https://example.com
python3 tls_scope.py example.com --compare
python3 tls_scope.py example.com --json
python3 tls_scope.py exemple.interne:8443 --ca-file autorite-interne.pem
```

Sur macOS, si `openssl version` affiche LibreSSL, installer OpenSSL avec
Homebrew et indiquer son chemin si nécessaire.

```sh
brew install openssl@3
python3 tls_scope.py example.com --openssl "$(brew --prefix openssl@3)/bin/openssl"
```

## Lire le rapport

- **Négocié.** Version, suite, groupe d'échange et signature de la poignée de
  main si observables. En TLS 1.3, le chiffrement AEAD et le hachage HKDF sont
  affichés séparément pour les suites usuelles. La signature TLS peut différer
  de la signature X.509, qui a servi à signer le certificat présenté. ALPN
  indique le protocole applicatif convenu, pas une requête HTTP réussie.
- **Offre client.** Les listes sont décodées depuis les octets du ou des
  `ClientHello` réellement envoyés par OpenSSL, dans leur ordre d'émission.
  Les groupes pris en charge et les parts de clé effectivement envoyées sont
  deux listes différentes. Les codes inconnus restent visibles en hexadécimal.
  En l'absence de `supported_versions`, la valeur historique du message est
  affichée, sans en déduire une liste complète de versions. Les valeurs
  GREASE et SCSV ne sont pas des algorithmes sélectionnables.
- **Profils testés côté serveur.** `--compare` effectue sept négociations
  supplémentaires si la connexion principale réussit. Les profils forcent
  TLS 1.2, TLS 1.3, chacun des deux groupes X25519 et X25519MLKEM768 en
  TLS 1.3, et chacune des trois suites TLS 1.3 les plus courantes.
  Un succès confirme qu'un profil précis a fonctionné. Un échec peut venir
  du client local, du réseau, du certificat ou du serveur. Ces résultats
  ne sont ni un inventaire exhaustif ni un ordre de préférence du serveur.
- **Verdict post-quantique.** Il porte sur l'échange de clés négocié, jamais
  sur le simple fait d'utiliser TLS 1.3. Un groupe peut être classique,
  hybride ou ML-KEM seul. Les anciens groupes expérimentaux Kyber connus
  sont signalés à part. Ce verdict ne déclare pas l'authentification X.509
  post-quantique.

La cible est une URL HTTPS, un nom ou une adresse IP avec port optionnel.
Un chemin d'URL est ignoré. Le script établit une connexion TCP directe,
sans QUIC/HTTP3 ni proxy HTTP, et vérifie l'identité et la chaîne avec
le magasin de confiance d'OpenSSL. Le résultat décrit le point de terminaison
joint à cet instant, qui peut être un CDN ou un répartiteur.

Les codes de sortie sont `0` si la négociation principale est confirmée,
`1` en cas d'échec et `2` pour une erreur d'usage. Avec `--compare`, les
échecs individuels restent visibles sans changer le résultat principal.
`--timeout` fixe le délai par tentative (5 secondes par défaut).

## Tests

```sh
python3 -B -m unittest -v
```

Le test d'intégration crée un certificat éphémère et un serveur TLS en
boucle locale. Il n'interroge aucun serveur public. Utiliser
`TLS_SCOPE_OPENSSL=/chemin/vers/openssl` pour choisir le binaire du test.

## Références

- [TLS 1.3 — RFC 8446](https://www.rfc-editor.org/rfc/rfc8446)
- [Registres TLS de l'IANA](https://www.iana.org/assignments/tls-parameters)
- [Options OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [Groupes TLS et échange post-quantique dans OpenSSL](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
