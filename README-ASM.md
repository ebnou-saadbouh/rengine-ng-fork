# Fork ASM de reNgine-ng

Extension **ASM (Attack Surface Management)** de reNgine-ng, orientée
**surveillance défensive** : découverte, priorisation et suivi de la surface
d'attaque, **sous contrôle humain**. L'IA **découvre, résume et priorise** ;
elle **n'exploite jamais**. La correction se fait via les outils internes
(gestion de patchs / vulnérabilités).

- **Dépôt** : `ebnou-saadbouh/rengine-ng-fork`
- **Branche** : `main-asm`
- **Base** : reNgine-ng v2.2.1

---

## 1. Principe d'architecture

Tout le code ASM est **isolé** et **n'altère pas le cœur de reNgine** :

- Code métier dans **`web/reNgine/asm/`**.
- Ajouts au cœur uniquement via de **petits hooks « fail-soft »** (si l'ASM
  plante, le scan continue) et des **migrations additives**.
- Tout changement dans un fichier cœur est encadré par des blocs
  `# === ASM fork ===` … `# === end ASM fork ===`.

Objectif : maintenance facile, pas de conflit avec les mises à jour reNgine.

---

## 2. Le pipeline automatique

À la fin de chaque **scan** (hook dans `web/reNgine/tasks/reporting.py`) :

```
Scan terminé
  → Enrichissement   (extraction CVE → EPSS/KEV/exposition/priorité)  enrichment.py (+ cve_extract.py)
  → Cycle de vie     (cahier : ce que le scan a vu ou non)            reNgine/asm/lifecycle.py
  → Revérification   (ce que le scan n'a pas vu : même test refait)   reNgine/asm/recheck.py
  → Inventaire       (toute adresse vue une fois reste connue)        reNgine/asm/inventory.py
  → DNS              (SPF, DMARC, noms abandonnés)                    reNgine/asm/names.py
  → Expositions      (ce qui est ouvert ou va expirer)                reNgine/asm/exposures.py
  → Plages IP        (à qui sont nos adresses : registres publics)    reNgine/asm/networks.py
  → Diff             (vs scan précédent réussi du MÊME moteur)         reNgine/asm/diff.py
  → Résumé par l'IA  (si changement notable et un modèle est choisi)  reNgine/asm/ai/writing.py
  → Message          (si changement notable : canaux natifs + email)  reNgine/asm/alerting.py
```

« Changement notable » = nouvelle(s) vuln(s), nouveau(x) port(s) ouvert(s), nouvelle(s)
adresse(s) ou nouvelle(s) exposition(s). Pour le **premier scan** d'un domaine, tout est nouveau :
le message part seulement s'il y a une faille P1 ou P2, ou une exposition. Chaque étape est
**fail-soft**. Aucun scan ne part tout seul, sauf si une personne choisit un rythme.

Ce qui s'écrit dépend de la fin du scan :

| Fin | Ce qu'il a vu | Ce qu'il n'a pas vu | Revérification | Diff, résumé, message |
|---|---|---|---|---|
| Réussi | écrit | écrit | oui | oui |
| Réussi, moteur **sans test de failles** (captures, découverte…) | rien à écrire | **rien** | non | oui |
| **Incomplet** (une étape a échoué) | écrit | **rien** | non | oui, sans « retiré » et avec la mention « Scan incomplet » |
| Arrêté par une personne | rien | rien | non | non |
| Test d'une seule adresse | écrit | **rien** | non | non |

**Un outil qui plante** (`reNgine/asm/tool_failures.py`) : il n'affiche rien, exactement comme
un outil qui ne trouve rien. Le code de fin de chaque outil est donc lu, et l'étape passe en
échec avec la raison, par exemple « Nuclei s'est arrêté en erreur (code 1) : … ». Ce qu'il avait
déjà trouvé est gardé. Cela vaut aussi pour les étapes internes, jamais affichées quand tout va
bien (visite des sites, Nmap). Fins normales, non signalées : un site éteint, un port fermé, un
nom qui n'existe plus, une gravité sans aucun test Nuclei.

**Attente par port** : Naabu 2.3.5 lit un nombre sans unité comme des **secondes** (corrigé par ses
auteurs dans la [version 2.7.0](https://github.com/projectdiscovery/naabu/releases)). reNgine écrivait
`-timeout 5000` : chaque port silencieux attendait la limite du système. Le fork écrit `5000ms`.
Mesuré sur un faux site derrière un pare-feu, 105 ports : 17 s, contre plus de 95 s (essai arrêté).

Naabu cherche l'adresse IP des noms avec des **serveurs DNS publics**, pas ceux de la machine. S'il
n'en trouve aucune, il ne teste aucun port. C'est signalé pour un test d'une seule adresse, ou si
un site du scan répond ; sinon, c'est que ces noms n'existent plus.

Limites : Dalfox finit avec le code 0 même en cas d'erreur. Pour lui, S3Scanner, Nmap, WAFW00F,
EyeWitness et la recherche de sous-domaines, seul un programme absent ou tué est signalé. Les outils
qui cherchent des pages (katana, gospider, gau…) ne le sont pas : une panne donne moins de
découvertes, jamais une faille « corrigée ». Leurs codes restent lisibles dans le journal du scan.

---

## 3. Features

### 3.1 Enrichissement & triage
- **EPSS** (FIRST), **KEV** (CISA), **exposition** (internet / interne / inconnu).
- **Triage = méthode CISA SSVC** (`reNgine/asm/triage.py`) : paliers
  **1 = KEV**, **2 = Exploitable**, **3 = Standard**, **4 = Faible**.
- Fichiers : `enrichment.py`, `triage.py`, `exposure.py`.
- **Pré-requis** : les CVE sont d'abord **extraits du texte** des findings
  (voir 3.7), sinon EPSS/KEV n'ont aucun identifiant à exploiter.
- **Mise à jour à la demande** (`threats.py`) : le bouton « Mettre à jour maintenant »
  (pages « Aujourd'hui » et Réglages → Plateforme) télécharge la liste KEV et les scores
  EPSS. Rien n'est téléchargé tout seul : une alerte s'affiche si la liste est vide, ou si
  l'une des deux sources a plus de 3 jours. Les failles **déjà au registre** changent de
  priorité tout de suite, sans nouveau scan, et le changement est écrit dans leur historique.
- **Panne** : si la CISA ne répond pas ou envoie une liste incomplète, l'ancienne liste reste.
  Si le site EPSS ne répond pas, le dernier score connu (`EpssScore`) reste utilisé.
- Visible dans l'onglet Vulnerabilities (colonne **Priority**) et le panneau de
  détail (« Priorisation (ASM) »).

### 3.2 Diff temporel
- Compare un scan au **précédent scan réussi du même domaine ET du même moteur**
  (évite le bruit entre moteurs de couverture différente).
- Deltas : vulns, ports, sous-domaines ajoutés/retirés + palier max des
  nouvelles vulns.
- Modèle `ScanDiff` ; consultable dans `/admin/` → **Scan diffs**.

### 3.3 Couche IA
- **Un seul choix de modèle** : **Réglages → Services externes**. Le même modèle explique une
  faille, donne un avis sur une adresse et résume les scans (`reNgine/asm/ai/client.py`).
  Un service extérieur (Anthropic/Claude, OpenRouter…) s'ajoute dans `/admin/` →
  **AI providers** ; s'il est actif, il passe avant ce choix et la page le signale.
- **Explications et avis** (`reNgine/asm/ai/writing.py`) : le modèle reçoit seulement les faits
  connus de l'outil et répond dans des cases fixes. Une référence CVE ou un lien absent de ces
  faits est signalé « à ne pas croire sans vérifier ». Le texte est écrit en arrière-plan : on
  peut quitter la page. Il porte le nom du modèle, la date et la personne qui l'a demandé.
- **Ce qui sort du serveur** : rien avec Ollama. Avec un service extérieur, le texte des failles
  et les adresses lui sont envoyés.
- **Résumé d'un scan** : écrit après un scan qui change quelque chose, ou à la demande dans la
  page du scan. **Synthèse du projet** : à la demande, dans Rapports → Ouvrir la synthèse. Dans
  ces deux textes, un nombre absent des faits est signalé. Les chiffres et les tableaux de la
  page viennent toujours de la base, jamais de l'IA.
- L'IA explique et résume. Elle n'exploite rien, ne lance rien et ne change aucune décision.

### 3.4 Couverture du monitoring
- Problème : un scan passif ne redécouvre qu'une fraction des sous-domaines.
- Solution : **re-scanner l'inventaire connu** au lieu de redécouvrir.
  `reNgine/asm/monitoring.py` → `launch_monitoring_scan(domain_id, engine_id)`
  injecte les sous-domaines connus comme `imported_subdomains`.
- Moteur dédié **« ASM - Monitoring (inventory) »** (sans `subdomain_discovery`).
- **Tests signés seulement** : tous les moteurs et « Revérifier » passent
  `-disable-unsigned-templates` à Nuclei. Les tests non signés par son équipe (collection
  geeknik livrée avec reNgine, `ssrf_nagli.yaml`, tests ajoutés à la main) restent
  installés mais ne sont pas lancés : ils peuvent être agressifs ou se tromper.
  - Pour lancer aussi des tests non signés (les tiens, par exemple) :
    `'signed_templates_only': false` dans le bloc `nuclei` du moteur. « Revérifier » ne
    lance jamais un test non signé.
  - Les failles déjà trouvées par ces tests restent dans le registre, avec la mention
    « Test non officiel » : une personne décide.

### 3.5 Garde-fou périmètre (scope)
- Bloque un scan **hors périmètre autorisé** en mode strict : scan complet,
  **sous-scan** (le nom du sous-domaine est contrôlé) et outils WAF/CMS.
- **Refus par défaut** : si le périmètre ne peut pas être vérifié, la cible est
  refusée, avec la raison affichée. (Exception voulue à la règle « fail-soft ».)
- Une règle est un nom (`societe.example` et ses sous-domaines), une IP ou une plage
  (`203.0.113.0/24`, /16 au plus).
- Limite : une règle sur un **nom** ne contrôle pas les IP ou hébergeurs derrière.
- Modèles `ScopePolicy` (strict on/off) + `ScopeRule` (motif + référence du
  mandat). `/admin/` → **Scope policies / Scope rules**.
- `reNgine/asm/scope.py` ; hooks dans `initiate_scan` et
  `initiate_subscan`. Anti-usurpation de suffixe.

### 3.6 Alerting
- Réutilise les notifications natives (Discord/Slack/Telegram/Lark) **+ email**.
- `reNgine/asm/alerting.py`. La réponse de chaque canal est lue. Un canal en échec est réessayé
  après 5 puis 10 minutes, sans renvoyer aux canaux qui ont déjà reçu le message. Le résultat
  (`ScanDiff.alert`) se lit dans la page du scan, ligne « Message à l'équipe ».
- **Réglages → Services externes → Envoyer un essai** dit quel canal a marché, et pourquoi un
  autre a échoué.

### 3.7 Extraction CVE
- Beaucoup de templates nuclei mettent le **CVE dans les références (texte)**,
  pas dans le champ structuré → `cve_ids` reste vide → EPSS/KEV/graphes/triage
  n'ont rien. `reNgine/asm/cve_extract.py` **extrait** les motifs `CVE-/CWE-` du
  texte (nom, description, références) et **crée les liens structurés**.
- Branché dans `enrich_scan` (avant l'enrichissement). Backfill de l'existant :
  `from reNgine.asm.cve_extract import backfill; backfill()`.
- Idempotent, défensif (ne fait que normaliser une donnée déjà présente).

### 3.8 Cycle de vie des vulnérabilités (le « cahier »)
- **Une ligne par vulnérabilité** : test (`template_id`) + hôte + **port**. Modèle
  `VulnerabilityLifecycle`, logique dans `reNgine/asm/lifecycle.py`.
- **Nom et IP** (`reNgine/asm/twins.py`) : le scanner teste exprès un site par son nom et par
  son IP. Même test, même port, même cible, et un nom qui mène à cette IP : c'est une seule
  faille. Les écrans, les compteurs, l'export et les alertes montrent une ligne, sous le nom,
  avec « aussi par l'IP ». Une décision, une confirmation ou une revérification vaut pour les
  deux. Rien n'est fusionné dans la base : si la faille est corrigée derrière le nom mais encore
  visible par l'IP, la ligne de l'IP revient seule dans la liste. Elle reste aussi à part si sa
  priorité est plus urgente ou si sa décision est différente.
- **Un journal** (`VulnerabilityEvent`) garde tout ce qui s'est passé : détections,
  absences, revérifications, décisions. La ligne n'est qu'un résumé recalculé depuis
  ce journal. On n'écrit donc jamais l'état ou la décision à la main.

**L'état est constaté par l'outil :**

| État | Ce qui le prouve |
|---|---|
| Nouvelle / Ouverte | la faille a été vue, par un scan ou par un test d'une seule adresse |
| Corrigée | le **même test** a été refait, le service a répondu, la faille n'y est plus |
| Plus exposée | plus rien ne répond : 3 contrôles de suite sur au moins 24 h (`GONE_MIN_CHECKS`, `GONE_MIN_SPAN`) |
| Réapparue | elle était corrigée ou plus exposée, elle est revue |

**Arrêter un scan** (`reNgine/asm/stop.py`) : l'outil en cours est tué en quelques secondes
(`CHECK_EVERY`), les étapes suivantes ne démarrent pas, et le scan n'écrit rien dans le
registre. Le supprimer pendant qu'il tourne l'arrête aussi. Un scan **terminé** puis
supprimé laisse ses lignes dans l'historique : ce qu'il a vu reste vrai.
Pour effacer les lignes d'un scan arrêté puis supprimé avant cette correction :
`manage.py asm_forget_scan --from "2026-01-31 21:15" --to "2026-01-31 21:45"` (montre
seulement ; ajouter `--apply` pour effacer).

Un scan qui ne voit plus une faille **ne prouve rien** (autre moteur, site en panne,
raté ponctuel) : il déclenche seulement une revérification. Si elle ne permet pas de
conclure, l'état ne change pas.

**Si un pare-feu nous bloque**, l'état ne change pas non plus : la faille est peut-être
encore là pour ceux qui ne sont pas bloqués. Elle est marquée « À confirmer » quand :
- le site refuse le test, même en partie (403, 406, 429) ou renvoie une page de blocage
  connue (F5, FortiWeb, Imperva, Sophos) ;
- le site refuse nos requêtes dès sa page d'accueil ;
- au moins 2 sites de la même cible cessent de répondre en même temps
  (`SILENT_SITES`). Un site qui ne répondait déjà plus depuis 7 jours ne compte pas.

Une personne vérifie alors sur le serveur et clique sur **« Confirmer la correction »** :
la faille passe « Corrigée », avec son nom et la date dans le journal. Le bouton n'est
proposé que là où l'outil ne peut pas conclure seul. Si la faille est revue, elle devient
« Réapparue ». Le mieux reste d'**autoriser l'adresse du scanner** dans le pare-feu.

**La décision est prise par une personne :** À traiter, Risque accepté (date de fin
obligatoire, 180 jours proposés), Faux positif, Pas à nous. À la date de fin, la
faille revient dans la liste.

**Revérifier** (`reNgine/asm/recheck.py`) : par le bouton de la fiche, ou
automatiquement après chaque scan de surveillance réussi, pendant 10 minutes au plus
(`AFTER_SCAN_BUDGET`) ; le reste passe après le scan suivant. Le garde-fou de
périmètre s'applique. Le bouton demande le droit de lancer un scan ; la décision et la
confirmation, celui de modifier la configuration des scans. Le journal garde les codes
reçus (200, 403, 404...).

Limites connues :
- seules les failles trouvées par un test **Nuclei signé** se revérifient ; celles de
  Dalfox, de CRLFuzz et des tests non signés se ferment avec « Confirmer la correction » ;
- une page de blocage inconnue qui répond « 200 » n'est pas reconnue ;
- si un pare-feu ignore notre adresse sur **un seul** site, l'outil croit le site arrêté.

Relire l'historique d'une cible (n'efface rien) :
`from reNgine.asm.lifecycle import rebuild_for_domain; rebuild_for_domain(domain_id)`.

Tests : `manage.py test startScan.tests.test_asm_register
startScan.tests.test_asm_recheck startScan.tests.test_asm_stop startScan.tests.test_asm_incomplete
startScan.tests.test_asm_ui_authz`, à lancer dans le
conteneur **celery**, où Nuclei est installé (ailleurs, ses tests sont ignorés).

### 3.9 Intégrations UI
- **Onglet « ASM »** sur le détail d'un scan (diff + digest + priorité max) —
  `startScan/templates/startScan/detail_scan.html` + vue `detail_scan`.
- **Bouton « Scan de surveillance (ASM) »** sur le résumé d'une cible —
  `target/summary.html` + vue `start_asm_monitoring`.
- **Page Settings « ASM — Périmètre (Scope) »** (gestion hors admin) —
  `scanEngine` : vue `scope_settings` + `settings/scope.html`.

### 3.10 Contrôle d'accès (rôle + projet)
Deux questions, chacune posée à **un seul endroit** du code :
- **Quelles données ?** `reNgine/access.py` rattache chaque modèle à son projet.
  L'API (`authorized(user, Model)`) et les pages `/<projet>/…/<id>`
  (`ProjectAccessMiddleware`) utilisent cette même règle. Un modèle ou une page
  non déclarés sont **refusés**.
- **Quelles actions ?** `api/permissions.py` : la lecture est ouverte aux membres
  du projet ; toute écriture est **refusée** tant que la vue n'indique pas le rôle
  exigé (`required_permissions`).
- `sys_admin` et superutilisateur voient tous les projets.
- Référence : OWASP ASVS v5, chapitre V8 (Authorization).
- Tests : `manage.py test startScan.tests.test_access_control`. Ils parcourent
  les routes de l'API et échouent si une nouvelle route oublie la règle.

---

### 3.11 Expositions : e-mail et noms abandonnés
Lu dans le DNS public après chaque scan, ou par « Revérifier maintenant ». Rien n'est envoyé aux
serveurs. Le client DNS est dans `reNgine/asm/resolver.py` (aucune bibliothèque à installer).

| Exposition | Ce qui est vérifié | Source |
|---|---|---|
| Protection e-mail | Une seule règle SPF, qui finit par `-all` ou `~all` (ou qui renvoie à une autre avec `redirect=`). Une règle DMARC avec `p=quarantine` ou `p=reject`. | Microsoft Learn : [SPF](https://learn.microsoft.com/defender-office-365/email-authentication-spf-configure), [DMARC](https://learn.microsoft.com/defender-office-365/email-authentication-dmarc-configure) ; RFC 7208 et 7489 |
| Nom abandonné | Un nom à nous mène (CNAME) à un nom qui n'existe plus. | Microsoft Learn : [Prevent dangling DNS entries](https://learn.microsoft.com/azure/security/fundamentals/subdomain-takeover) |

- Un nom abandonné a trois niveaux : un service que n'importe qui peut recréer (par exemple
  `….azurewebsites.net`), un domaine absent du DNS public (sans doute à vendre, à vérifier), ou une adresse
  morte sans reprise évidente. La liste des services est dans `CLAIMABLE`
  (`reNgine/asm/names.py`) : la partie Azure vient de la page de Microsoft, les autres
  (Heroku, Netlify…) sont notre ajout.
- **Pas de réponse du DNS = rien ne change.** Une exposition se ferme seulement après une lecture
  réussie.
- Les questions vont aux serveurs DNS de la machine qui héberge l'outil. Depuis le réseau interne,
  un DNS privé peut répondre autre chose qu'à un client : la vue juste est celle du VPS externe.
- Limites : un service supprimé qui répond encore par une page d'erreur n'est pas vu ici, ce sont
  les tests « takeover » de Nuclei qui le cherchent. DKIM n'est pas vérifié : son nom de règle
  (« selector ») ne se devine pas de l'extérieur.

### 3.12 Noms ressemblants
**Découverte → Noms ressemblants → Chercher maintenant**. L'outil écrit les noms proches des
nôtres (lettre qui se ressemble, lettre oubliée, autre extension, mot ajouté…) et demande au DNS
lesquels existent (`reNgine/asm/lookalikes.py`).
- Jamais lancé tout seul. Seulement des questions DNS : rien n'est envoyé à ces domaines.
- Une personne classe chaque nom : suspect, à nous, sans danger. La liste des noms suspects se
  copie pour l'équipe messagerie.
- Si le réseau du serveur répond pour tous les noms, même inventés, la page le dit et ne garde rien.
- Limites : un nom acheté mais pas encore utilisé dans le DNS n'est pas vu ; un nom de moins de
  5 lettres est comparé seulement par lettres ressemblantes, extension et mot ajouté.

### 3.13 Plages IP de l'entreprise
**Découverte → À examiner → Chercher nos plages IP**, et tout seul après chaque scan réussi
(`reNgine/asm/networks.py`). Comme Microsoft Defender EASM, dont la
[découverte](https://learn.microsoft.com/azure/external-attack-surface-management/what-is-discovery)
part aussi des blocs d'adresses, des numéros AS et du titulaire WHOIS.

1. Nos noms mènent à des adresses IP. L'outil demande aux **registres publics** à qui elles sont
   (RDAP, RFC 9082/9083 ; le bon registre est donné par la liste de l'IANA, RFC 9224), et à
   [RIPEstat](https://stat.ripe.net/docs/data_api) quel réseau (AS) les annonce.
2. Si le titulaire porte **un nom comme le nôtre** (nos domaines, ou l'organisation du WHOIS), la
   plage arrive dans « À examiner », avec les autres plages du même titulaire.
3. Une personne répond : à nous, prestataire, pas à nous. **Avant, aucune machine de la plage n'est
   cherchée.** Une plage déjà connue peut aussi être écrite à la main (« Nos plages IP »).
4. Après « À nous », le bouton **Chercher les machines** essaie une cinquantaine de ports courants
   sur chaque adresse (Naabu, 150 connexions à la fois, 4 096 adresses au plus). Les machines
   inconnues sont listées avec leurs ports et leur nom DNS inversé.
5. Une personne choisit lesquelles ajouter aux adresses à scanner.

| Raison affichée | Lien |
|---|---|
| Contient nos adresses, et son titulaire a un nom comme le nôtre | fort |
| Donnée au même titulaire, d'après le registre | moyen |
| Annoncée par un réseau (AS) dont le nom est comme le nôtre | moyen |
| Au moins 3 de nos adresses dans une plage de 32 adresses ou moins | faible |

- Ce qui sort d'ici : des adresses IP, des numéros AS, des identifiants publics d'organisation.
  Jamais un nom de domaine ni le nom du projet. Les noms de personnes ne sont pas gardés.
- Un registre muet ne change rien. Une réponse est gardée 30 jours. 60 adresses au plus par recherche.
- Limites : une plage plus grande que /16 (IPv4) ou /32 (IPv6) n'est pas proposée (c'est celle d'un
  opérateur) ; une plage donnée au nom de l'opérateur, sans le nôtre, ne se devine pas : l'écrire à
  la main ; en IPv6, les machines ne se cherchent pas (trop d'adresses).

### 3.14 Export pour un autre outil
Un fichier JSON avec toutes les failles et expositions d'un projet, pour ouvrir puis fermer des
tickets dans un outil interne.
- Page : **Rapports → tout le registre (JSON)**. Commande :
  `… manage.py easm_export <projet> > export.json`
- Format `easm-export`, version 1 (`web/easm/export.py`). Chaque ligne a un identifiant qui ne
  change pas (`finding-12`, `exposure-7`), son état, la décision prise et un champ `to_handle`
  (reste-t-il quelque chose à faire ?).
- L'envoi direct vers un outil précis reste à écrire : il faut son nom et sa documentation.

---

## 4. Configuration

### 4.1 Intelligence artificielle
Avec le serveur Ollama livré : **Réglages → Services externes** → télécharger un modèle, le
choisir, puis « Lui poser une question simple » : la page donne sa vitesse sur votre machine.

| Modèle proposé | Téléchargement | Machine |
|---|---|---|
| `qwen3.8:27b` | environ 18 Go | carte graphique de 24 à 28 Go conseillée ; possible sans, mais lent |
| `llama3.2:3b` | environ 2 Go | fonctionne sans carte graphique, textes plus simples |

- Le nom `qwen3.8:27b` et la valeur de 28 Go viennent du dépôt officiel d'Ollama
  (`app/catalog/catalog_test.go`). 18 Go et 24 Go viennent de guides extérieurs : à confirmer au
  premier téléchargement.
- L'image d'Ollama est l'image **officielle** `ollama/ollama`. Sa version se change dans `.env`
  (`OLLAMA_VERSION`). Un modèle récent demande une version récente.
- Les modèles sont gardés dans le volume `ollama_data`, monté sur `/root/.ollama` (documentation
  d'Ollama, `docs/docker.mdx`). **Un modèle téléchargé avant ce changement est à télécharger
  de nouveau** : il était rangé dans le conteneur, pas dans le volume.

Pour un service extérieur : `/admin/` → **AI providers** → Add :

| Champ | Exemple local | Exemple cloud |
|---|---|---|
| name | `Ollama-local` | `OpenRouter-Claude` |
| base_url | `http://ollama:11434/v1` | `https://openrouter.ai/api/v1` |
| api_key | *(vide)* | `sk-or-...` |
| model | `llama3.2:3b` | `anthropic/claude-3.5-sonnet` |
| is_active / is_default | ✅ / ✅ | ✅ / ✅ |

### 4.2 Alerting — canaux natifs
Configurer un webhook dans reNgine : **Settings → Notification**.

### 4.3 Alerting — email (SMTP)
À ajouter dans le `.env` (racine du projet) :
```
EMAIL_HOST=smtp.exemple.com
EMAIL_PORT=587
EMAIL_HOST_USER=compte@exemple.com
EMAIL_HOST_PASSWORD=mot_de_passe_application
EMAIL_USE_TLS=True
DEFAULT_FROM_EMAIL=rengine-asm@exemple.com
ASM_ALERT_EMAIL_RECIPIENTS=toi@exemple.com,equipe@exemple.com
```
Secrets → restent dans `.env` (jamais commités).

### 4.4 Revérification — contrôle de notre propre connexion
Avant de dire qu'un service ne répond plus, l'outil vérifie que **notre** connexion
marche : un de ces hôtes doit répondre sur le port 443. À changer dans `.env` si le
serveur n'a pas le droit de les joindre (sinon rien ne passera « Plus exposée ») :
```
ASM_CONNECTIVITY_HOSTS=api.first.org,www.cisa.gov
```

### 4.5 Garde-fou périmètre
`/admin/` → **Scope rules** (ajouter motifs + référence mandat), puis
**Scope policies** → cocher `strict_mode` pour le projet. Ne l'activer qu'une
fois les règles saisies.

---

## 5. Utilisation

### Lancer un scan de surveillance (sur l'inventaire connu)
Dans l'interface : **Targets → Initiate Scan → « ASM - Monitoring (inventory) »**, en
laissant vide la liste des sous-domaines. « Rescan », les scans programmés, les scans de
plusieurs cibles et le bouton « Scan de surveillance (ASM) » de **Target Summary** font la
même chose : ce moteur reçoit toujours les adresses déjà connues de la cible. Une liste
saisie à la main est respectée.

L'inventaire vient des scans encore présents : si tous sont supprimés, il est vide et il
faut relancer un scan complet.

En ligne de commande :
```bash
docker compose -f docker/docker-compose.yml exec -T celery \
  poetry run -C /home/rengine/rengine python3 manage.py shell -c "
from scanEngine.models import EngineType
from targetApp.models import Domain
from django.contrib.auth.models import User
from reNgine.asm.monitoring import launch_monitoring_scan
e = EngineType.objects.get(engine_name='ASM - Monitoring (inventory)')
d = Domain.objects.get(name='MON_DOMAINE')
u = User.objects.filter(is_superuser=True).first()
print(launch_monitoring_scan(d.id, engine_id=e.id, initiated_by_id=u.id if u else None))
"
```

### La nouvelle interface (`/easm/`)
Elle est installée **à côté** de l'ancienne : mêmes comptes, mêmes droits, même base. Rien
n'est retiré de l'ancienne, on passe de l'une à l'autre quand on veut.

| | Adresse |
|---|---|
| Nouvelle interface | `https://<serveur>/easm/`, ou « New EASM interface » dans le menu du compte |
| Ancienne interface | `https://<serveur>/`, ou « Ancienne interface » dans le menu du compte |

- **Vue d'ensemble** : ce qui attend une décision, ce qui est nouveau, et l'état de la surface.
- **Statistiques** : trois pages de graphiques (`easm/stats.py`) :
  - **Correction** : failles à traiter, arrivées et réglées par semaine, âge, failles KEV,
    délai de correction par priorité, gravité, CVE, CWE ;
  - **Exposition** : adresses apparues et disparues (7 ou 30 jours), services sensibles
    ouverts, certificats et domaines qui expirent, pays, ports, technologies ;
  - **Surveillance** : sites testés depuis 7 jours, scans réussis ou non, prochains scans.

  Les services sensibles, les apparitions et disparitions, les fins de certificat et les
  failles KEV suivent les tableaux de bord de Microsoft Defender EASM. Un service sensible est
  reconnu au **numéro du port**. Les certificats sont ceux des **sites web** seulement, lus par
  httpx (`-tls-grab`) pendant la visite des sites ; la date de fin d'un domaine vient du WHOIS,
  lu à la demande dans la fiche du domaine.
- **À traiter → Failles** : le registre, une ligne par faille. Les résultats de niveau
  « information » sont dans leur propre onglet « Pour information ». C'est un choix
  d'affichage : rien n'est effacé, et une faille P1 ou P2 reste toujours dans « À traiter ».
- **À traiter → Expositions** : ce qui est ouvert à Internet ou va expirer, sans être une faille :
  services sensibles, certificats, noms de domaine, e-mail, noms abandonnés. Pas de P1 à P4 ici.
- **Découverte** : « À examiner » (ce qui a été trouvé autour de nos domaines, plages IP comprises :
  rien n'est testé avant une réponse), « Noms ressemblants », lancer un scan, rythme, historique.
- **Inventaire** : adresses, domaines, certificats, ports, carte, captures, pages, traces publiques. Chaque adresse
  reçoit un statut (à nous, prestataire, à surveiller, à confirmer, à vérifier), repris des
  états d'inventaire de Microsoft Defender EASM.
- **Scans** : suivre en direct, journal des commandes, message envoyé à l'équipe. Un scan pendant
  lequel aucun site n'a répondu est signalé : il ne dit rien sur les failles.
- **Rapports**, **Réglages** : tout ce que l'ancienne interface réglait.

Français ou anglais, clair ou sombre : boutons en haut à droite, à gauche du nom. Le code est dans
`web/easm/`. Les textes sont écrits en français dans le code, l'anglais est dans
`web/easm/en.lang`, et un test refuse un texte sans traduction.

L'outil **n'invente aucun délai de correction** : il affiche l'âge d'une faille et, pour une
faille du catalogue KEV, la date fixée par la CISA.

### Workflow recommandé
- **Déploiement** : faire tourner l'ASM depuis un **VPS externe** (vue
  « attaquant » = vraie surface publique ; évite que le scan interne déclenche
  les protections réseau et bloque le travail quotidien).
- **Périodiquement** : un scan *full* (avec amass) → rafraîchit l'inventaire.
- **Entre deux** : « ASM - Monitoring (inventory) » → re-vérifie l'existant
  (rapide, sans amass) → alimente **cahier**, expositions, diff, résumé et message.

> Le moteur « inventory » lance **nuclei complet** (tous les tests signés,
> sévérités low→critical) : la surveillance re-teste donc **toute** la surface
> connue, ce qui rend l'état du cahier digne de confiance.

---

## 6. Interfaces admin (`/admin/` → section STARTSCAN)
- **Scope policies / Scope rules** — garde-fou
- **Scan diffs** — diffs + digest IA (`ai_digest`)
- **AI providers** — modèles IA (local/cloud)

---

## 7. Migrations ASM
| Migration | Contenu |
|---|---|
| `0069_asm_epss_kev_scandiff` | champs EPSS/KEV sur Vulnerability + `ScanDiff` + `KevCatalog` |
| `0070_asm_scope_guardrail` | `ScopePolicy` + `ScopeRule` |
| `0071_asm_ai_provider` | `AIProvider` |
| `0072_asm_scandiff_ai_digest` | `ai_digest` / `ai_digest_at` sur `ScanDiff` |
| `0073_asm_vuln_lifecycle` | `VulnerabilityLifecycle` (le cahier de cycle de vie) |
| `0074` à `0076` | dernière détection brute, scans de transition, décision humaine |
| `0077_asm_journal` | `VulnerabilityEvent` (journal), port, résultat des revérifications |
| `0078_asm_journal_carry_over` | reprend l'ancien cahier : dates, états, décisions ; une ligne par port |
| `0079_asm_lifecycle_drop_markers` | retire deux colonnes remplacées par le journal |
| `0080_asm_blocked_checks` | libellés « Test bloqué » et « Correction confirmée » (aucune donnée modifiée) |
| `0081_asm_seen_alone` | libellé « Vue par un test d'une seule adresse » (aucune donnée modifiée) |
| `0082_asm_epss_scores` | `EpssScore` (dernier score EPSS connu de chaque CVE), libellé « Priorité changée » |
| `0083_asm_certificates` | `Certificate` (certificat de chaque site web) et un index qui accélère les pages de la nouvelle interface |
| `0084_asm_inventory_exposures` | `Asset` (inventaire permanent), `Exposure`, `Lead` (« À examiner »), personne qui a lancé un scan |
| `0085_asm_fill_inventory` | remplit l'inventaire avec les adresses déjà connues |
| `0086_exposure_check_requested_at` | heure de la demande de revérification d'une exposition |
| `0087_ai` et `dashboard/0017_ai` | `AIText` (explications, avis, rapports écrits par l'IA), réglage « laisser réfléchir » |
| `0088_alert` | résultat du message de chaque canal, résumé d'un scan par l'IA |
| `0089_dns_facts` | `DnsFact` (ce que le DNS a répondu), deux nouvelles sortes d'expositions |
| `0090_lookalikes` | `Lookalike` et `LookalikeSearch` (noms ressemblants) |
| `0091_networks` | `Network` (à qui est une plage) et `NetworkSearch` (recherches) |
| `easm/0001_initial` | `AssetNote` : statut, équipe et note d'une adresse (nouvelle interface) |

Le conteneur web les applique à chaque démarrage. À la main : `… manage.py migrate`

`0078` ne se défait **pas** : sauvegarder la base avant, sans scan en cours.
```bash
make backup                                  # la base, dans backups/
make backup FILES=1                          # la base et les fichiers des scans
make restore FILE=backups/easm-….dump        # remettre une sauvegarde
```
Une ligne qui couvrait plusieurs ports est séparée. La décision reste sur le port
affiché, et une note demande de décider pour les autres (filtre « Décisions à revoir »).

---

## 8. Exploitation / dépannage
- Après un changement de **code cœur** (hook), **redémarrer celery** quand
  **aucun scan ne tourne** (une tâche en cours n'est pas reprise après restart).
- Après un changement **UI/statique**, `restart web` (+ `proxy` si 502) suffit.
- **amass** (scan *full*) est lent/gourmand en RAM → réservé à la découverte
  ponctuelle ; le monitoring utilise les moteurs ASM sans amass.

---

## 9. Suite
**En cours** : retours sur la nouvelle interface et ses graphiques, puis la fin du lot
« priorités » : étude de la directive CISA
**BOD 26-04** (10 juin 2026). Elle remplace BOD 19-02 et BOD 22-01 et classe les corrections
selon quatre critères : exposition publique, présence dans KEV, exploitation automatisable,
impact technique.

**Fait depuis** : inventaire permanent, découverte avec réponse humaine, rythme au choix,
expositions, e-mail et noms abandonnés, noms ressemblants, plages IP, texte écrit par l'IA, export JSON,
messages avec réponse de chaque canal, sauvegarde et restauration.

**Reste à faire** :
1. **Lien direct avec l'outil interne de correction** : il faut son nom et sa documentation. En
   attendant, l'export JSON (3.14) donne tout.
2. **VPS externe** : installation et protection.
3. Trier la collection **geeknik** : garder les tests utiles et sans danger.
4. **Nettoyage technique** : restes de l'audit, versions des bibliothèques à fixer.

**À vérifier sur un vrai réseau**, impossible sur le banc d'essai fermé : découverte de nouveaux
sous-domaines, WHOIS, registres des adresses IP, qualité des textes d'un vrai modèle d'IA, envoi par les vrais canaux.

**Idées, non décidées** : signal d'exploit public par CVE, historique EPSS, priorité des
failles sans CVE par les tags nuclei, surveillance des journaux de certificats (CT).

**Refusé** : surveillance tous les jours, responsable et date limite par faille, message du matin.

## 10. Décidé / fait au-delà des étapes 1→6
- **Moteurs testés** : les 15 moteurs livrés vont au bout sur un banc d'essai fermé, avec des
  sites fictifs. Durées mesurées sur ce banc : surveillance 3 à 8 minutes, scan complet 16 à
  42 minutes. Non vérifiable sans Internet : la découverte de nouveaux sous-domaines.
- **Nouvelle interface** (`web/easm/`), à côté de l'ancienne (voir 5).
- Un scan peut être **programmé** à heure fixe. L'heure est celle du serveur (UTC).
- **HackerOne retiré** : page de réglage, bouton « Report to Hackerone » et envoi automatique
  pendant un scan. L'outil n'envoie plus de faille à ce service.
- **To-do / Recon Note retirés** : page, menu, boutons et API.
- Pour ces deux retraits, les tables et colonnes restent en base : aucune donnée existante
  n'est supprimée et il n'y a pas de migration.
- **Tri du tableau des failles** : les numéros de colonnes de la page et du serveur sont
  alignés, et un test le vérifie. Le tri par priorité fonctionne.
- **Extraction CVE** (3.7), **cycle de vie / cahier** (3.8), **intégrations UI** (3.9).
- Diff recalé sur le **même moteur** (3.2).
- Déploiement visé sur **VPS externe** (vue attaquant, n'impacte pas l'interne).
