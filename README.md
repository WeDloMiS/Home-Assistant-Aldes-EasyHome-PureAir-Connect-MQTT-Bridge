# Aldes VMC Local Bridge — WeDloMiS

Application Home Assistant OS pour collecter localement les mesures d'une Aldes EasyHome PureAir Compact Connect équipée d'une AldesConnect Box, et piloter ses modes via MQTT.

**Version 1.3.0** — mesures datées, observation du mode demandé et diagnostic TCP en session.

Ce projet est un fork communautaire, non affilié à Aldes. Il émule le point de terminaison MQTT/TLS Azure attendu par la Box et transmet les données à Mosquitto. La télémétrie de ce pont n'est pas relayée vers Azure ; cela ne garantit pas que la Box n'effectue aucune autre connexion Internet.

## Nouveautés et migration 1.3.0

Sauvegarder l’application et ses données, mettre à jour le pont seul, conserver les options et vérifier les 34 entités avec les diagnostics actifs. La découverte remplace les topics d’état des 13 capteurs et du sélecteur. Les identifiants, les quatre modes de l’interface et les topics de commande restent identiques. Attendre la première publication de chaque champ. Une restauration de la sauvegarde suivie de la redécouverte rétablit les anciens topics.

- Le flux brut reste intact. Pour chaque champ reconnu et exploitable, le pont publie sur `<topic_prefix>/fields/<clé>` un JSON retenu contenant la valeur et `received_at` (heure UTC de réception par le pont). Exemple : `{"TmpCu":192,"received_at":"2026-01-01T10:00:00.000+00:00"}`. Les températures brutes sont en dixièmes de degré. Un champ absent, nul, non numérique pour une mesure, un produit explicitement différent ou un paquet marqué DUP ou RETAIN ne renouvelle pas la mesure. La relecture d’une valeur retenue conserve sa date. Cette date ne garantit ni la date d’échantillonnage physique ni la plausibilité de la valeur. Un rejeu sans marqueur est indétectable. Les valeurs sont conservées par le broker, sans rattrapage des pertes hors ligne.
- **Session MQTT** ajoute `tcp` au dernier PINGREQ ou PUBLISH (mêmes champs que les fermetures, sinon null) et `mode_command`. Après écriture d’une commande de mode prise en charge, le pont indique `target`, `sent_at` et `status=pending`. Un nouveau ConVe correspondant dans les 15 minutes produit `observed` avec `observed_at`. Une valeur différente est visible dans `observed` et laisse la demande en attente. À échéance, le statut devient `unconfirmed`. Une nouvelle demande remplace la précédente. Le suivi s’efface en fin de session. Une concordance ne prouve ni la cause du changement ni la durée des vacances. Aucune commande automatique supplémentaire.
- Les cibles suivies sont Daily (V), Holiday (W), Guest (X) et Boost (Y). Le programme Z reste lisible sur le mode brut. Les autres commandes, dont CMO, ne sont pas confirmées. Aucun indice de qualité d’air, unité PWM ou sens supplémentaire des champs non documentés n’est déduit. Le planning et les clés inconnues restent dans le flux brut.

## Nouveautés de la version 1.2.2

- Date du dernier PINGREQ et âge de ce ping à la fermeture.
- Compteurs de PINGREQ et PUBLISH entrants par session.
- Statistiques TCP Linux à la fermeture quand le système les fournit.
- Historique persistant des dix dernières sessions terminées.
- Nouveaux attributs Home Assistant sur **Session MQTT** et **Déconnexions**. Les 34 entités, les commandes, les publications brutes et les délais des watchdogs restent inchangés.

## Nouveautés de la version 1.2.1

- Trace facultative des champs connus des PUBLISH, sans leurs valeurs ni les noms de champs inconnus.
- Résumé de fermeture enrichi avec le dernier PUBLISH et le résultat de son PUBACK, même si des pings ont suivi.
- Durée de la dernière session terminée, distincte de la durée de coupure.
- Compteurs persistants par motif de fermeture, accessibles avec la durée sur le capteur **Déconnexions**. Les 34 entités et les commandes restent identiques.

## Nouveautés de la version 1.2.0

- 16 diagnostics MQTT Discovery supplémentaires sur le périphérique existant (34 entités au total). Les 18 entités historiques, leurs identifiants, les commandes et les publications brutes restent inchangés.
- Signal périodique du pont, testament MQTT, état de la session Box, dates du dernier paquet et de la dernière télémétrie.
- Statistiques persistantes de déconnexion et de reprise, compteurs de fermetures par watchdog sur 6 h et 24 h.
- Traces optionnelles des acquittements QoS 1 sans aperçu du contenu des publications. La cause des silences intermittents reste à déterminer.

## Nouveautés de la version 1.1.0

- Détection et fermeture des sessions MQTT silencieuses selon le keepalive annoncé par la Box.
- Watchdog indépendant de la télémétrie, configurable (30 minutes par défaut).
- Reconnexion automatique à Mosquitto, y compris si le broker est indisponible au démarrage.
- Gestion des délais TLS et des sessions concurrentes ; protection contre le rejeu de commandes retenues.
- Journalisation des pings et des causes de fermeture sans identifiants d'authentification.
- Compatibilité conservée avec les 18 entités MQTT Discovery de la version 1.0.1.
- Récupérations automatiques observées sur matériel réel en 1.1.0.

## Installation HAOS

1. Installer et configurer Mosquitto et l'intégration MQTT de Home Assistant.
2. Ouvrir la boutique des applications (anciennement modules complémentaires), puis ajouter ce dépôt :

   `https://github.com/WeDloMiS/Home-Assistant-Aldes-EasyHome-PureAir-Connect-MQTT-Bridge`

3. Installer **Aldes VMC Local Bridge (WeDloMiS)**. Ce dépôt n'est pas une intégration HACS.
4. Renseigner les options ci-dessous, vérifier les prérequis réseau, puis démarrer l'application.
5. Contrôler le journal : version, connexion Mosquitto (`rc=0`), connexion de la Box, PINGREQ/PINGRESP et publications de mesures. Les premières mesures peuvent n'arriver qu'après plusieurs minutes.

### Configuration réseau

- Le DNS utilisé par la Box doit résoudre `aldesiotsuite.azure-devices.net` vers l'adresse IP de Home Assistant. Exemple fictif : `192.168.1.10`. Utiliser une surcharge DNS locale (UDM, AdGuard Home, Technitium, etc.).
- Vérifier cette résolution auprès du DNS réellement utilisé par la Box : `nslookup aldesiotsuite.azure-devices.net <IP_DNS>`.
- Le port TCP **8883** doit être disponible sur HAOS et accessible à la Box. Si Mosquitto l'expose déjà, vérifier les dépendances avant de retirer son exposition TLS. Conserver son port MQTT 1883 pour le pont et les autres clients qui l'utilisent.
- Ne pas exposer 8883 sur Internet. Limiter l'accès à la Box ou au réseau IoT de confiance. Le pont utilise un certificat auto-signé et conserve la compatibilité TLS ancienne requise par certains modules. Il ne valide pas les jetons SAS Azure.
- Une seule instance du pont doit être active à la fois.

### Options

| Option | Défaut | Rôle |
| --- | --- | --- |
| `device_mac` | obligatoire | MAC du module Wi-Fi, 12 caractères hexadécimaux (les séparateurs sont acceptés). |
| `device_suffix` | `_EASYH` | Suffixe d'identification MQTT. |
| `device_name` | Aldes VMC | Nom du périphérique Home Assistant. |
| `device_model` | EasyHome PureAir | Modèle déclaré. |
| `topic_prefix` | `aldes/vmc` | Préfixe des topics sur Mosquitto. |
| `mqtt_host`, `mqtt_user`, `mqtt_password` | vides | Utiliser le service MQTT du Supervisor automatiquement ; sinon renseigner le broker et son authentification. |
| `mqtt_port` | 1883 | Port du broker en mode manuel. |
| `enforce_keepalive` | true | Fermer une session sans paquet MQTT valide pendant 1,5 × le keepalive annoncé par la Box. |
| `telemetry_watchdog` | true | Fermer une session qui ne produit plus de mesures, même si les pings continuent. |
| `telemetry_timeout_minutes` | 30 | Délai de silence des mesures (15 à 1440 minutes). |
| `log_mqtt_ping` | true | Journaliser les pings MQTT ; désactivable pour alléger le journal. |
| `diagnostics_enabled` | true | Publier les diagnostics. Désactiver pour retirer leurs configurations Discovery et messages retenus à la connexion au broker. |
| `diagnostics_interval_seconds` | 60 | Période du signal en secondes, de 10 à 300. Adapter les seuils de supervision en conséquence. |
| `log_mqtt_puback` | false | Tracer temporairement les PUBACK, les identifiants de paquet, DUP, la durée des écritures et le dernier échange avant fermeture. |
| `log_mqtt_publish_fields` | false | Ajouter aux traces RX les noms autorisés des champs présents et le nombre des autres champs. Indépendant de la trace PUBACK. |

## Mise à jour depuis la version 1.2.1

Sauvegarder le module et ses données avant la mise à jour. Conserver les options actuelles avec `diagnostics_enabled: true`. Aucune nouvelle option à saisir. Mettre à jour uniquement le pont, puis vérifier sa version, la découverte des 34 entités, la reprise des compteurs et la réception de nouvelles mesures.

Les anciennes fermetures restent comptabilisées. Leur contexte détaillé ne peut pas être reconstitué. L’historique commence vide et se remplit à partir de la première fermeture en 1.2.2, y compris lors d’un arrêt propre. Pour revenir en 1.2.1, restaurer la sauvegarde complète. L’ancien lecteur rejette le champ supplémentaire du fichier et réinitialiserait les compteurs.

## Mise à jour depuis la version 1.2.0

Sauvegarder l’application **avec ses données** avant la mise à jour. Conserver les options existantes et mettre à jour le pont seul. Vérifier la version, les deux lignes de découverte, le signal et une nouvelle mesure. Aucun changement de configuration Home Assistant requis.

La migration conserve les totaux, les fenêtres et les dates. Elle reprend les deux compteurs de watchdog et regroupe les autres déconnexions antérieures dans `legacy`. La durée reste inconnue jusqu’à la première fermeture après migration. Pour revenir en 1.2.0, restaurer la sauvegarde complète. Le lecteur 1.2.0 rejette les nouveaux champs du fichier et réinitialiserait les compteurs.

## Mise à jour depuis la version 1.1.0

1. Sauvegarder l'application et ses données. Conserver l'identité, le préfixe et les paramètres MQTT existants. Mettre à jour uniquement le pont.
2. Vérifier la version, la connexion au broker et les deux lignes de découverte (18 entités historiques et 16 diagnostics). Attendre un signal frais puis une mesure. Vérifier les identifiants réellement créés dans Home Assistant.
3. En cas de retour à la version précédente, désactiver d'abord les diagnostics en 1.2.x et vérifier leur retrait avec le broker connecté avant de restaurer la sauvegarde. Un retour direct peut laisser des configurations retenues. Ne jamais interpréter des données historiques seules comme un état courant.

## Migration depuis la version 1.0.1 d'origine

1. Sauvegarder la configuration et les options de l'application originale.
2. Arrêter l'ancienne application, désactiver son démarrage automatique et son éventuel watchdog. Ne pas la désinstaller immédiatement.
3. Installer ce fork depuis la boutique. Reprendre **à l'identique** la MAC, le suffixe, le nom du périphérique et le préfixe MQTT.
4. Démarrer le fork ; vérifier la connexion, les mesures et les modes. Le fork possède son propre espace de données et peut générer un nouveau certificat auto-signé.
5. En cas de problème, arrêter le fork, puis redémarrer l'application originale.

Les topics et identifiants MQTT Discovery demeurent compatibles avec la version 1.0.1 : 13 capteurs, 1 sélecteur (Holiday, Daily, Guest, Boost) et 4 boutons. Aucune modification du dashboard n'est requise si les options d'identité restent identiques.

## Surveillance et diagnostic

Le keepalive MQTT est distinct de la publication des mesures. Une Box annonçant 180 s doit envoyer des paquets MQTT suffisamment souvent : le pont clôture la session silencieuse après 270 s. Les échanges PINGREQ/PINGRESP prolongent la session, mais pas le délai de fraîcheur des mesures.

Le second watchdog laisse 30 minutes par défaut à la Box pour envoyer des mesures. Les messages JSON sans champ de mesure ne remettent pas ce délai à zéro. Après fermeture, la Box doit se reconnecter normalement ; le pont ne redémarre jamais matériellement la Box. Les journaux indiquent notamment `reason=keepalive_timeout`, `reason=telemetry_timeout` et `reason=superseded_session`.

En cas de panne Mosquitto, le pont retente sa connexion et republie la découverte après reconnexion. Les publications reçues pendant l'indisponibilité peuvent être perdues ; aucune ancienne commande n'est rejouée. La réception d'un PUBACK ne garantit ni l'application effective d'une commande par la VMC ni l'enregistrement de la télémétrie dans HA.

### Examiner une fermeture

Pour une observation temporaire, modifier uniquement ces options et redémarrer le pont.

```yaml
log_mqtt_ping: true
log_mqtt_puback: true
log_mqtt_publish_fields: true
```

Vérifier les options dans la ligne `traces` au démarrage. Sur le topic events de la Box, `fields` liste uniquement les clés des 13 capteurs, `productid` et `week_planning` présentes au premier niveau, même nulles. `other_fields` compte les autres clés. `measurement=1` indique au moins un champ de mesure numérique reconnu avant filtrage des drapeaux MQTT. Les autres cas portent les mentions `invalid_json`, `non_object` ou `other_topic`. La publication brute reste inchangée. Les journaux peuvent contenir des identifiants réseau, à masquer avant partage.

Avec `log_mqtt_puback`, rapprocher les lignes RX, TX et CLOSE par session puis par identifiant de paquet. CLOSE indique la durée de session et l’âge du dernier PUBLISH en secondes, sa taille en octets, son identifiant et le résultat de l’écriture de son PUBACK en millisecondes. Un tiret indique une donnée absente, notamment pour le PUBACK en QoS 0. Les derniers types RX/TX peuvent être un ping et sa réponse. `write_ok` ne prouve pas la réception distante. `peer_closed` indique une fin de lecture, sans en établir la cause. Après observation, remettre les deux traces facultatives à `false`.

### Contrat des diagnostics

Sous `<topic_prefix>/diagnostics/`, les messages JSON utilisent `schema_version: 1`. Les dates sont en UTC ISO 8601. Une date ou une durée inconnue vaut `null`. Seul `availability` est en texte brut.

| Topic | Retenu | Champs et interprétation |
| --- | --- | --- |
| `availability` | Oui | `online` lors du signal, `offline` à l'arrêt ou par testament MQTT après détection de rupture. |
| `heartbeat` | Non | `at`, `online`, `version`. Le signal dépend de la boucle d'écoute et de la progression du worker actif. |
| `session` | Non | `connected`, `connected_at`, `last_packet_at`, `keepalive_seconds`. En session, aussi `ping_count`, `publish_count`, `last_ping_at`, `session_id`, `last_packet_type` et `keepalive_timeout_seconds` (null si inactif). |
| `telemetry` | Oui | `last_telemetry_at`, date de réception par le pont d'une publication avec au moins un champ de mesure numérique reconnu avant filtrage des drapeaux MQTT. |
| `statistics` | Oui | `disconnections`, `reconnections`, `keepalive_timeouts`, `telemetry_timeouts`, `broker_reconnections`, `last_disconnect_at`, `last_disconnect_reason`, `last_reconnect_at`, `last_downtime_seconds`, `windows`, `last_session_duration_seconds`, `disconnect_reasons`, `recent_closures`. |
| `events` | Non | `event` (connected, disconnected, reconnected), `at`, `session_id` local au processus et, à la fermeture, le contexte décrit ci-dessous. Flux indicatif, sans garantie de livraison. |

Les deux capteurs binaires indiquent la présence du pont et la session Box. Les 14 capteurs donnent six dates, deux durées en secondes, le dernier motif et cinq compteurs. Les états de session et du signal expirent après trois périodes et sont republiés après reconnexion ou réception du statut HA `online`. Un pont hors ligne rend ces entités indisponibles. Le signal courant doit être vérifié même si le broker rejoue `online`. Une panne complète du broker nécessite une vérification indépendante.

La télémétrie reste datée même après redémarrage. Un message partiel peut la renouveler sans actualiser toutes les sondes. La réception par Home Assistant doit être contrôlée séparément. Un PUBACK écrit avec succès confirme uniquement l'écriture locale.

Les compteurs et dates historiques sont sauvegardés dans `/data/diagnostics.json`. Les compteurs repartent de zéro si le fichier est absent ou invalide. Les premières connexions après démarrage sont exclues des reprises. Les fermetures incluent les remplacements de session et arrêts propres. La durée de coupure mesure le délai entre la fermeture et la reconnexion dans le même processus, hors silence préalable. Une coupure brutale peut perdre les derniers événements.

Depuis la 1.2.1, le capteur **Déconnexions** expose aussi `last_session_duration_seconds` (du CONNECT accepté à la fermeture, précision milliseconde) et `disconnect_reasons` (totaux cumulés par motif normalisé). La somme des motifs, y compris `legacy`, donne le nombre de déconnexions. Une fin de lecture `peer_closed` correspond à `connection_closed`, distinct de `client_disconnect` (paquet DISCONNECT), `connection_reset`, `bridge_shutdown` et des deux watchdogs. Un ancien message retenu peut donner deux attributs nuls.

Les attributs du compteur de déconnexions exposent `windows.watchdogs_6h`, `windows.watchdogs_24h` et `windows.since` sous les noms `watchdogs_6h`, `watchdogs_24h` et `since`. Ces fenêtres glissantes comptent uniquement les fermetures pour silence MQTT ou absence de télémétrie, sur les 1 024 dernières fermetures de ce type. Vérifier la durée d'observation avant d'interpréter un zéro.

### Attributs de session et historique en 1.2.2

Sur **Session MQTT**, `ping_count` et `publish_count` repartent de zéro au CONNECT accepté. Ils comptent les PINGREQ et PUBLISH MQTT entrants valides, y compris QoS 0 et doublons, indépendamment de la présence de mesures. `last_ping_at` reste nul avant le premier ping. Sans session, les trois attributs valent `null`.

Sur **Déconnexions**, `recent_closures` contient au plus dix objets, le plus récent en premier. Chaque objet reprend les données de l’événement `disconnected` sans l’enveloppe `schema_version` et `event`. Les compteurs cumulés et les fenêtres de watchdog restent indépendants de cette limite.

| Champs | Lecture |
| --- | --- |
| `at`, `session_id`, `reason`, `session_duration_seconds` | Date UTC de fin, numéro local au processus, motif normalisé et durée. Le numéro peut être réutilisé après redémarrage. |
| `ping_count`, `publish_count`, `last_ping_age_s` | Totaux de la session et secondes depuis le dernier PINGREQ à la fermeture. |
| `last_rx`, `last_tx` | Types des derniers paquets MQTT reçus et écrits. |
| `last_publish_age_s`, `last_publish_bytes`, `last_publish_id` | Âge du dernier PUBLISH en secondes, taille du contenu en octets et identifiant si QoS 1. |
| `last_puback`, `last_puback_duration_ms` | Résultat local de l’écriture pour ce PUBLISH (`write_ok`, `failed` ou `null`) et durée en millisecondes. |
| `tcp` | Instantané côté pont. `unacked` indique les segments en attente d’acquittement, `total_retrans` les retransmissions cumulées de la connexion et `rtt_us` l’estimation du temps aller-retour en microsecondes. |

Une information absente vaut `null`. La lecture de [TCP_INFO sous Linux](https://github.com/torvalds/linux/blob/master/include/uapi/linux/tcp.h) précède la fermeture de la socket par son propriétaire. Elle peut manquer sur certaines plateformes, lors d’un remplacement de session ou d’un arrêt. Un compteur TCP à zéro ne prouve pas que le logiciel de la Box a traité un PUBACK. Une retransmission ne désigne pas le paquet MQTT concerné.

La trace CLOSE enrichie reste liée à `log_mqtt_puback`. Les attributs restent disponibles avec les traces désactivées. Aucun contenu de publication, identifiant matériel ni secret n’entre dans l’historique. Vérifier la fraîcheur du signal avant d’interpréter un message de statistiques retenu.

Dans **Outils de développement → Modèle**, adapter au besoin les deux identifiants générés par Home Assistant. Attendre un ping et une publication, puis vérifier la première fermeture naturelle sans interrompre la Box.

```jinja
{% set s = 'binary_sensor.aldes_vmc_session_mqtt' %}
{% set d = 'sensor.aldes_vmc_deconnexions' %}
{% set h = state_attr(d, 'recent_closures') %}
Session {{ states(s) }}
PINGREQ {{ state_attr(s, 'ping_count') }}
PUBLISH {{ state_attr(s, 'publish_count') }}
Dernier ping {{ state_attr(s, 'last_ping_at') }}
{% if h is none %}
Historique indisponible
{% elif h %}
{{ h[0] | to_json(pretty_print=True) }}
{% else %}
Aucune fermeture enregistrée en 1.2.2
{% endif %}
```

## Développement

Tests locaux (sans matériel, sans broker réel) :

```bash
python3 -m pip install cryptography
python3 -B -m unittest -v test_bridge
```

## Crédits et licence

Fork du projet original [DKFR67](https://github.com/DKFR67/Home-Assistant-Aldes-EasyHome-PureAir-Connect-MQTT-Bridge), lui-même inspiré de [djo1338/aldes-mqtt-bridge](https://github.com/djo1338/aldes-mqtt-bridge) et des travaux de [aalmazanarbs/hassio_aldes](https://github.com/aalmazanarbs/hassio_aldes).

Licence [MIT](LICENSE). Le copyright d'origine est conservé.
