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

À chaque **scan réussi** (hook dans `web/reNgine/tasks/reporting.py`) :

```
Scan terminé
  → Enrichissement   (extraction CVE → EPSS/KEV/exposition/priorité)  enrichment.py (+ cve_extract.py)
  → Cycle de vie     (cahier : nouveau / ouvert / corrigé / réapparu) reNgine/asm/lifecycle.py
  → Diff             (vs scan précédent réussi du MÊME moteur)         reNgine/asm/diff.py
  → Digest IA        (si changement notable)                          reNgine/asm/ai/digest.py
  → Alerte           (si changement notable : natif + email)          reNgine/asm/alerting.py
```

« Changement notable » = nouvelle(s) vuln(s), nouveau(x) port(s) ouvert(s) ou
nouveau(x) sous-domaine(s). Chaque étape est **fail-soft**.

---

## 3. Features

### 3.1 Enrichissement & triage
- **EPSS** (FIRST), **KEV** (CISA), **exposition** (internet / interne / inconnu).
- **Triage = méthode CISA SSVC** (`reNgine/asm/triage.py`) : paliers
  **1 = KEV**, **2 = Exploitable**, **3 = Standard**, **4 = Faible**.
- Fichiers : `enrichment.py`, `triage.py`, `exposure.py`.
- **Pré-requis** : les CVE sont d'abord **extraits du texte** des findings
  (voir 3.7), sinon EPSS/KEV n'ont aucun identifiant à exploiter.
- Visible dans l'onglet Vulnerabilities (colonne **Priority**) et le panneau de
  détail (« Priorisation (ASM) »).

### 3.2 Diff temporel
- Compare un scan au **précédent scan réussi du même domaine ET du même moteur**
  (évite le bruit entre moteurs de couverture différente).
- Deltas : vulns, ports, sous-domaines ajoutés/retirés + palier max des
  nouvelles vulns.
- Modèle `ScanDiff` ; consultable dans `/admin/` → **Scan diffs**.

### 3.3 Couche IA (multi-fournisseurs)
- **Registre `AIProvider`** : ajoute des modèles **local (Ollama)** ou
  **cloud (OpenAI, Anthropic/Claude, OpenRouter…)** via `/admin/` → **AI providers**.
- **Client unique « compatible OpenAI »** (`reNgine/asm/ai/client.py`) : un seul
  code pour tous les fournisseurs (il suffit de `base_url` + `api_key` + `model`).
- **Digest IA** (`reNgine/asm/ai/digest.py`) : résume un diff et priorise, en
  français. Défensif (jamais d'exploitation). Stocké sur `ScanDiff.ai_digest`.

### 3.4 Couverture du monitoring
- Problème : un scan passif ne redécouvre qu'une fraction des sous-domaines.
- Solution : **re-scanner l'inventaire connu** au lieu de redécouvrir.
  `reNgine/asm/monitoring.py` → `launch_monitoring_scan(domain_id, engine_id)`
  injecte les sous-domaines connus comme `imported_subdomains`.
- Moteur dédié **« ASM - Monitoring (inventory) »** (sans `subdomain_discovery`).

### 3.5 Garde-fou périmètre (scope)
- Bloque un scan **hors périmètre autorisé** en mode strict : scan complet,
  **sous-scan** (le nom du sous-domaine est contrôlé) et outils WAF/CMS.
- **Refus par défaut** : si le périmètre ne peut pas être vérifié, la cible est
  refusée, avec la raison affichée. (Exception voulue à la règle « fail-soft ».)
- Limite : la règle porte sur les **noms**, pas sur les IP ou hébergeurs derrière.
- Modèles `ScopePolicy` (strict on/off) + `ScopeRule` (motif + référence du
  mandat). `/admin/` → **Scope policies / Scope rules**.
- `reNgine/asm/scope.py` ; hooks dans `initiate_scan` et
  `initiate_subscan`. Anti-usurpation de suffixe.

### 3.6 Alerting
- Réutilise les notifications natives (Discord/Slack/Telegram/Lark) **+ email**.
- `reNgine/asm/alerting.py` ; idempotent via `ScanDiff.notified`.

### 3.7 Extraction CVE
- Beaucoup de templates nuclei mettent le **CVE dans les références (texte)**,
  pas dans le champ structuré → `cve_ids` reste vide → EPSS/KEV/graphes/triage
  n'ont rien. `reNgine/asm/cve_extract.py` **extrait** les motifs `CVE-/CWE-` du
  texte (nom, description, références) et **crée les liens structurés**.
- Branché dans `enrich_scan` (avant l'enrichissement). Backfill de l'existant :
  `from reNgine.asm.cve_extract import backfill; backfill()`.
- Idempotent, défensif (ne fait que normaliser une donnée déjà présente).

### 3.8 Cycle de vie des vulnérabilités (le « cahier »)
- **Source de vérité unique** par vuln, suivie dans le temps : états
  **nouveau / ouvert / corrigé / réapparu**. Modèle `VulnerabilityLifecycle`,
  logique dans `reNgine/asm/lifecycle.py`.
- **Identité** d'une vuln = `template_id` + **sous-domaine** (stable ; ni l'URL
  volatile, ni le CVE trop rare).
- **Règle de couverture** (clé pour le multi-moteur) : *seul un moteur qui a déjà
  vu une vuln peut changer son état*. Un moteur qui ne la couvre pas ne peut donc
  **jamais** la marquer « corrigée » à tort.
- **Lissage du flapping** : « corrigé » seulement après `FIX_CONFIRM_SCANS` (= 2)
  absences consécutives par un moteur qui la couvre.
- **Fraîcheur** : `last_seen_date` = quand l'état a été confirmé (utile si les
  scans sont espacés).
- Reconstruire depuis l'historique :
  `from reNgine.asm.lifecycle import rebuild_for_domain; rebuild_for_domain(domain_id)`.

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

## 4. Configuration

### 4.1 Fournisseur IA (obligatoire pour le digest)
`/admin/` → **AI providers** → Add :

| Champ | Exemple local | Exemple cloud |
|---|---|---|
| name | `Ollama-local` | `OpenRouter-Claude` |
| base_url | `http://ollama:11434/v1` | `https://openrouter.ai/api/v1` |
| api_key | *(vide)* | `sk-or-...` |
| model | `llama3.2:3b` | `anthropic/claude-3.5-sonnet` |
| is_active / is_default | ✅ / ✅ | ✅ / ✅ |

Télécharger un modèle local : `docker compose -f docker/docker-compose.yml exec ollama ollama pull llama3.2:3b`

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

### 4.4 Garde-fou périmètre
`/admin/` → **Scope rules** (ajouter motifs + référence mandat), puis
**Scope policies** → cocher `strict_mode` pour le projet. Ne l'activer qu'une
fois les règles saisies.

---

## 5. Utilisation

### Lancer un scan de surveillance (sur l'inventaire connu)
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

### Workflow recommandé
- **Déploiement** : faire tourner l'ASM depuis un **VPS externe** (vue
  « attaquant » = vraie surface publique ; évite que le scan interne déclenche
  les protections réseau et bloque le travail quotidien).
- **Périodiquement** : un scan *full* (avec amass) → rafraîchit l'inventaire.
- **Souvent** : « ASM - Monitoring (inventory) » → re-vérifie l'existant
  (rapide, sans amass) → alimente **cahier** + diff + digest + alerte.

> Le moteur « inventory » lance **nuclei complet** (templates par défaut,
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

Appliquer : `… manage.py migrate startScan`

---

## 8. Exploitation / dépannage
- Après un changement de **code cœur** (hook), **redémarrer celery** quand
  **aucun scan ne tourne** (une tâche en cours n'est pas reprise après restart).
- Après un changement **UI/statique**, `restart web` (+ `proxy` si 502) suffit.
- **amass** (scan *full*) est lent/gourmand en RAM → réservé à la découverte
  ponctuelle ; le monitoring utilise les moteurs ASM sans amass.

---

## 9. Backlog v2 (idées)
- **Refonte front-end** complète : le **cahier** (3.8) comme **écran central**
  (registre des vulns + filtres « à traiter / changements / corrigées », digest
  en bandeau), en gardant les graphes utiles. *(prochaine grande étape)*
- **Export** vers les 2 outils internes (patch mgmt + vuln mgmt).
- Enrichir le **rapport PDF** natif avec les données ASM (priorité, diff, digest, cahier).
- Signal **PoC/exploit public** par CVE (renforce le triage).
- **Historique EPSS** (évolution du risque dans le temps).
- Affiner la priorité des findings **sans CVE** via les **tags nuclei**.
- Lissage « intelligent » du flapping côté diff (en complément du cahier).
- Monitoring **TLS / logs CT** (crt.sh) — *perspective*.
- Détection de **takeover** de sous-domaine — *perspective (non prioritaire)*.
- **Planification auto** des surveillances — *écarté (lancement manuel préféré)*.

## 10. Décidé / fait au-delà des étapes 1→6
- **Extraction CVE** (3.7), **cycle de vie / cahier** (3.8), **intégrations UI** (3.9).
- Diff recalé sur le **même moteur** (3.2).
- Déploiement visé sur **VPS externe** (vue attaquant, n'impacte pas l'interne).
