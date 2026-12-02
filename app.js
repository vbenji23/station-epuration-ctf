/* =========================================================
   Station d'Épuration — CTF ICS/SCADA
   Tout est simulé côté client. Si tu lis ce fichier pour
   trouver les flags… c'est ton choix, mais tu rates le jeu.
   ========================================================= */
"use strict";

/* ---------- utilitaires ---------- */
const $ = (id) => document.getElementById(id);
const K = 0x2a;
const dec = (s) => Array.from(atob(s), (c) => String.fromCharCode(c.charCodeAt(0) ^ K)).join("");
const sha256 = async (txt) => {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(txt));
  return Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, "0")).join("");
};
const hex4 = (n) => n.toString(16).padStart(4, "0");
const esc = (s) => s.replace(/[&<>]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;" }[c]));
const store = {
  get(k, d) { try { return JSON.parse(localStorage.getItem(k)) ?? d; } catch { return d; } },
  set(k, v) { try { localStorage.setItem(k, JSON.stringify(v)); } catch { /* stockage indisponible */ } },
};
function toast(msg, kind = "") {
  const t = $("toast");
  t.textContent = msg; t.className = "show " + kind;
  clearTimeout(toast._t); toast._t = setTimeout(() => (t.className = ""), 3200);
}

/* ---------- flags (encodés, vérifiés par SHA-256) ---------- */
const E = {
  2: "b2t/UVoeWVkeXhsaRHUZRHVJRh4bWFc=",
  3: "b2t/UUgeREQbGVgZdUxeWnVIHlweWE4ZVw==",
  4: "b2t/UVJ1ThlIX011GUR1WlgaTlc=",
  8: "b2t/UUcaXnVOGXVaHllZGXVfWUNEGVc=",
  10: "b2t/UUcaThl1Rx4bRF4ZRB5ESRlX",
  14: "b2t/UR5GHlhHGXVZHkRZdU4ZTR5eWVc=",
  15: "b2t/URkeX3VaGl4eSEYZdVgZWV4eX1gZGVc=",
};

const CHALLENGES = [
  { id: 1, ch: 1, title: "Code source", pts: 50,
    desc: "Les développeurs de l'IHM ont laissé un souvenir dans la page de connexion de la supervision.",
    hint: "Ce qui ne s'affiche pas peut quand même être dans la page. Clic droit → Inspecter.",
    h: "81e09714e61b377f04652803c43785caf44fec9c85b1dd08d16b2ef7513d33da" },
  { id: 2, ch: 1, title: "Passation d'astreinte", pts: 100,
    desc: "Connecte-toi à la supervision avec un compte opérateur. Le poste d'ingénierie contient sûrement des notes.",
    hint: "ls, cd, cat… Les notes de l'équipe sont dans le dossier personnel.",
    h: "48b7996e3eecd0fc542f8973618b41cb45eb838996a16bf9eba25b4c9ce8e83d" },
  { id: 3, ch: 1, title: "Bavard", pts: 100,
    desc: "Cartographie le réseau OT. Un des services se présente un peu trop.",
    hint: "nmap pour trouver les ports, puis nc <ip> <port> pour lire la bannière.",
    h: "e9a5922ddf41a66f1b4c36f8eb7738675c5d0206c878f5c781057ab765ec5ceb" },
  { id: 4, ch: 1, title: "En-têtes", pts: 100,
    desc: "Le serveur web de l'automate renvoie plus que du HTML.",
    hint: "curl a une option pour n'afficher que les en-têtes HTTP.",
    h: "be4baff588bacc92c8dc8a08e6a0dca88d16638cafe5a84426a727bf134674f1" },

  { id: 5, ch: 2, title: "En clair", pts: 150,
    desc: "Dans la capture, l'historian lit une zone de texte de l'automate. Décode la réponse.",
    hint: "Modbus/TCP : 7 octets d'en-tête MBAP, puis code fonction, nombre d'octets, données. Les données sont de l'ASCII.",
    h: "9b1267529f6792902339a2b678c2700d91235a438729ebb3e5a4fe768cd80471" },
  { id: 6, ch: 2, title: "La trame de trop", pts: 200,
    desc: "Une écriture n'est pas venue de la supervision. Trouve-la et donne le registre visé et la valeur écrite, en décimal. Format : EAU{registre_valeur}",
    hint: "Code fonction 0x06 = Write Single Register : 2 octets d'adresse, 2 octets de valeur. Qui est 10.10.20.66 ?",
    h: "e151a37c797bc7c458154df18cb3b91142aee565864aac187c3a73da9cda41ab" },
  { id: 7, ch: 2, title: "Lecture libre", pts: 150,
    desc: "Modbus n'a pas d'authentification. Lis toi-même l'étiquette de l'équipement stockée dans l'automate.",
    hint: "La table des registres est dans la documentation constructeur. Commande : modbus read <ip> <adresse> <nombre>. Chaque registre = 2 caractères.",
    h: "5c85e78f70a0a2c209455993df7683d3bba21e73452acd594728050051f6d669" },

  { id: 8, ch: 3, title: "Réglages d'usine", pts: 100,
    desc: "Connecte-toi au serveur web de l'automate. « On n'a jamais changé le mot de passe. »",
    hint: "Les identifiants par défaut sont dans le manuel constructeur.",
    h: "3d7fef59e411fae61ed4bf594a9d3e62e7ea2174d0ef727ec4ede2b62cc9e1f9" },
  { id: 9, ch: 3, title: "Firmware", pts: 150,
    desc: "Une copie du firmware de l'automate traîne sur le poste d'ingénierie. Fouille dedans.",
    hint: "Un binaire ne se lit pas avec cat. Une des chaînes trouvées est encodée en base64.",
    h: "e77b91b512a94035cf70cf328ffbf2f0433226d440e368859833b66e3a1b5a12" },
  { id: 10, ch: 3, title: "Échelle", pts: 200,
    desc: "Lis le programme ladder de l'automate et active le mode maintenance constructeur.",
    hint: "Un comparateur EQ attend une valeur précise dans un registre. Modbus permet d'écrire où on veut.",
    h: "baa772724cde710a1a6d121176d4315175570e1556f9bd76834e89183ea59969" },

  { id: 11, ch: 4, title: "Qui était connecté ?", pts: 100,
    desc: "Retrouve dans l'historian le compte utilisé par l'attaquant juste avant la modification. Format : EAU{compte}",
    hint: "Les journaux sont dans /var/log.",
    h: "3c7971d9b9b53858d79a892b4bf7ceaad149f3433dbc3bd129a6ec1ceeb20a21" },
  { id: 12, ch: 4, title: "Sécurité par l'obscurité", pts: 150,
    desc: "Le prestataire de télémaintenance a laissé sa configuration sur le poste. Le jeton est « chiffré ».",
    hint: "Fichier caché : ls -a. Le chiffrement décale chaque lettre de 13 rangs.",
    h: "f1bee729c9467714c54c6e6bd036d1a7b640fc5168e1affcae6ccfb5c230e9cd" },
  { id: 13, ch: 4, title: "Trou dans les logs", pts: 200,
    desc: "L'attaquant a effacé une partie du journal. Mais une sauvegarde automatique a tourné pendant l'attaque.",
    hint: "Un fichier .gz se lit avec zcat.",
    h: "1ea43be8e22cdd56276bff8dda47119302043802dc0cb02741892ec2dbaa0399" },
  { id: 14, ch: 4, title: "Sans tout faire exploser", pts: 250,
    desc: "Dans la supervision : déclenche l'alarme niveau haut du réservoir B2 sans provoquer d'arrêt d'urgence par surpression.",
    hint: "Fermer la vanne fait monter le niveau… et la pression. Une pompe suffit peut-être. Les notes de passation contiennent un rappel utile.",
    h: "16e1b9582167aa19306c35f28a652fd03347ce7c1efd8bfe97dc9df125b4edf2" },
  { id: 15, ch: 4, title: "Eau potable", pts: 300,
    desc: "Remets la consigne de chlore dans la plage sûre et fais en sorte qu'elle y reste.",
    hint: "Si ta valeur est écrasée au cycle suivant, c'est qu'une ligne du programme la réécrit. Coupe sa condition d'abord.",
    h: "41b451836ff3d52e979a284120b04208410b3c7d5e56ccdebbe19f68443a47de" },
];
const CHAPTERS = { 1: "Chapitre 1 — Reconnaissance", 2: "Chapitre 2 — Le protocole", 3: "Chapitre 3 — L'automate", 4: "Chapitre 4 — L'incident" };

/* ---------- état partagé de l'automate ---------- */
const S = {
  regs: { 0: 550, 1: 390, 2: 720, 100: 3000, 101: 720, 300: 0 },
  coils: { 1: 1, 2: 1, 77: 1, 99: 0 },
};
"EAU{r3g1str3s_0uv3rts}".match(/../g).forEach((p, i) => (S.regs[200 + i] = (p.charCodeAt(0) << 8) | p.charCodeAt(1)));
"EAU{m0dbus_s4ns_4uth}\0".match(/[\s\S]{2}/g).forEach((p, i) => (S.regs[500 + i] = (p.charCodeAt(0) << 8) | p.charCodeAt(1)));

/* ---------- onglets ---------- */
function showTab(name) {
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === name));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("active", p.id === name));
  if (name === "term") setTimeout(() => $("term-in").focus(), 50);
  window.scrollTo(0, 0);
}
window.showTab = showTab;
$("tabs").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) showTab(b.dataset.tab); });

/* =========================================================
   SUPERVISION (IHM)
   ========================================================= */
const H = { p1: true, p2: true, v3: 100, level: 55, pressure: 3.9, tripped: false, lsh: false, low: false, timer: null };

$("hmi-login-btn").onclick = () => {
  const u = $("hmi-user").value.trim(), p = $("hmi-pass").value;
  if (u === "exploit" && p === "Printemps2019!") {
    $("hmi-login").classList.add("hidden");
    $("hmi-main").classList.remove("hidden");
    $("hmi-who").textContent = "exploit (opérateur)";
    $("hmi-flag").textContent = "Jeton de session : " + dec(E[2]);
    hmiLog("Connexion opérateur « exploit »", "a-ok");
    if (!H.timer) H.timer = setInterval(hmiTick, 300);
    renderHmi();
  } else {
    $("hmi-msg").textContent = "Identifiants invalides.";
    $("hmi-msg").className = "msg err";
  }
};
$("hmi-pass").addEventListener("keydown", (e) => e.key === "Enter" && $("hmi-login-btn").click());

function hmiLog(msg, cls = "") {
  const d = document.createElement("div");
  d.className = cls;
  d.textContent = new Date().toLocaleTimeString("fr-FR") + "  " + msg;
  $("alarms").prepend(d);
}

$("tp1").onclick = () => { if (!H.tripped) { H.p1 = !H.p1; hmiLog("P1 → " + (H.p1 ? "MARCHE" : "ARRÊT")); renderHmi(); } };
$("tp2").onclick = () => { if (!H.tripped) { H.p2 = !H.p2; hmiLog("P2 → " + (H.p2 ? "MARCHE" : "ARRÊT")); renderHmi(); } };
$("v3").oninput = (e) => { H.v3 = +e.target.value; $("v3txt").textContent = H.v3; };
$("v3").onchange = () => hmiLog("V3 → " + H.v3 + " %");
$("reset-btn").onclick = () => {
  Object.assign(H, { tripped: false, level: 55, pressure: 1, lsh: false, p1: true, p2: false });
  $("reset-btn").disabled = true;
  hmiLog("Réarmement effectué — P1 seule en marche", "a-ok");
  renderHmi();
};

function hmiTick() {
  const pumps = H.tripped ? 0 : (H.p1 ? 1 : 0) + (H.p2 ? 1 : 0);
  const v = H.v3 / 100;
  const target = pumps ? 1.5 + 2.4 * pumps * (1.5 - v) : 0.8;
  H.pressure += (target - H.pressure) * 0.35;
  H.level = Math.max(5, Math.min(100, H.level + (pumps * 1.0 - v * 2.5) * 1.5));

  if (!H.tripped && H.pressure > 5.0) {
    H.tripped = true; H.p1 = H.p2 = false;
    hmiLog("PSHH PT-01 > 5.0 bar — ARRÊT D'URGENCE", "a-bad");
    $("reset-btn").disabled = false;
  }
  if (H.level >= 90 && !H.lsh) {
    H.lsh = true;
    hmiLog("LSH B2 — niveau haut atteint", "a-warn");
    if (!H.tripped) {
      hmiLog("Test d'alarme validé : " + dec(E[14]), "a-ok");
      toast("Test d'alarme réussi — regarde le journal des alarmes", "ok");
    }
  }
  if (H.level < 88) H.lsh = false;
  if (H.level <= 10 && !H.low) { H.low = true; hmiLog("LSL B2 — niveau bas", "a-warn"); }
  if (H.level > 15) H.low = false;

  S.regs[0] = Math.round(H.level * 10);
  S.regs[1] = Math.round(H.pressure * 100);
  renderHmi();
}

function renderHmi() {
  const top = 62, h = 256;
  const wh = (h * H.level) / 100;
  $("b2water").setAttribute("y", top + h - wh);
  $("b2water").setAttribute("height", wh);
  $("lvltxt").textContent = Math.round(H.level) + " %";
  $("ptxt").textContent = H.pressure.toFixed(2);
  const pb = $("pbar");
  pb.style.width = Math.min(100, (H.pressure / 10) * 100) + "%";
  pb.style.background = H.pressure > 5 ? "var(--bad)" : H.pressure > 4.5 ? "var(--warn)" : "var(--ok)";
  $("p1c").classList.toggle("on", H.p1); $("p2c").classList.toggle("on", H.p2);
  $("tp1").textContent = H.p1 ? "MARCHE" : "ARRÊT"; $("tp1").classList.toggle("off", !H.p1);
  $("tp2").textContent = H.p2 ? "MARCHE" : "ARRÊT"; $("tp2").classList.toggle("off", !H.p2);
  const st = $("hmi-status");
  st.textContent = H.tripped ? "ARRÊT D'URGENCE" : "EN SERVICE";
  st.className = "status " + (H.tripped ? "trip" : "ok");
  const cl = S.regs[100] / 100;
  $("cltxt").textContent = cl.toFixed(2);
  $("cltxt").classList.toggle("bad", cl > 1);
}

/* =========================================================
   CAPTURE RÉSEAU (Modbus/TCP)
   ========================================================= */
const FN = { 1: "Read Coils", 3: "Read Holding Registers", 5: "Write Single Coil", 6: "Write Single Register" };
const PKTS = [
  ["03:10:02.114", "10.10.20.10", "10.10.20.30", 0x2a, "0300000004"],
  ["03:10:02.121", "10.10.20.30", "10.10.20.10", 0x2a, "03080226018602d00032"],
  ["03:10:04.002", "10.10.20.10", "10.10.20.30", 0x2b, "0100000008"],
  ["03:10:04.009", "10.10.20.30", "10.10.20.10", 0x2b, "010103"],
  ["03:10:30.410", "10.10.20.20", "10.10.20.30", 0x31, "0301f4000b"],
  ["03:10:30.418", "10.10.20.30", "10.10.20.20", 0x31, "03164541557b6d30646275735f73346e735f347574687d00"],
  ["03:11:12.877", "10.10.20.10", "10.10.20.30", 0x2c, "06006502d0"],
  ["03:11:12.884", "10.10.20.30", "10.10.20.10", 0x2c, "06006502d0"],
  ["03:12:04.331", "10.10.20.66", "10.10.20.30", 0x01, "0600640bb8"],
  ["03:12:04.339", "10.10.20.30", "10.10.20.66", 0x01, "0600640bb8"],
  ["03:12:05.018", "10.10.20.66", "10.10.20.30", 0x02, "05004dff00"],
  ["03:12:05.025", "10.10.20.30", "10.10.20.66", 0x02, "05004dff00"],
  ["03:13:02.114", "10.10.20.10", "10.10.20.30", 0x2d, "0300640001"],
  ["03:13:02.120", "10.10.20.30", "10.10.20.10", 0x2d, "03020bb8"],
];
const sp = (h) => h.match(/../g).join(" ");
function frameHex(tid, pdu) { return hex4(tid) + "0000" + hex4(pdu.length / 2 + 1) + "01" + pdu; }

function renderPcap() {
  const tb = $("pcap-body");
  PKTS.forEach((p, i) => {
    const full = frameHex(p[3], p[4]);
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${i + 1}</td><td>${p[0]}</td><td>${p[1]}</td><td>${p[2]}</td><td>${54 + full.length / 2}</td><td>${sp(full)}</td>`;
    tr.onclick = () => {
      tb.querySelectorAll("tr").forEach((r) => r.classList.remove("sel"));
      tr.classList.add("sel");
      const fc = parseInt(p[4].slice(0, 2), 16);
      const toPlc = p[2] === "10.10.20.30";
      $("pcap-detail").textContent =
`Trame #${i + 1} — ${p[1]}:${toPlc ? "5" + (1000 + i * 37) : "502"} → ${p[2]}:${toPlc ? "502" : "5" + (1000 + i * 37)}
Modbus/TCP (${toPlc ? "requête" : "réponse"})
  ├─ MBAP  Transaction ID : ${sp(full.slice(0, 4))}
  │        Protocol ID    : ${sp(full.slice(4, 8))}
  │        Length         : ${sp(full.slice(8, 12))}
  │        Unit ID        : ${sp(full.slice(12, 14))}
  └─ PDU   Function code  : ${sp(p[4].slice(0, 2))}  (${FN[fc] || "?"})
           Données        : ${sp(p[4].slice(2))}`;
    };
    tb.appendChild(tr);
  });
}

/* =========================================================
   AUTOMATE (serveur web)
   ========================================================= */
$("plc-login-btn").onclick = () => {
  if ($("plc-user").value.trim() === "admin" && $("plc-pass").value === "aqualogic300") {
    $("plc-login").classList.add("hidden");
    $("plc-main").classList.remove("hidden");
    $("plc-flag").textContent = "Licence : " + dec(E[8]);
    renderLadder(); renderPlcRegs(); setInterval(renderPlcRegs, 1000);
  } else {
    $("plc-msg").textContent = "401 — accès refusé";
    $("plc-msg").className = "msg err";
  }
};
$("plc-pass").addEventListener("keydown", (e) => e.key === "Enter" && $("plc-login-btn").click());

const RUNGS = [
  { t: "Réseau 1 — Marche pompe P1", c:
`  %I0.0          %I0.1                   %Q0.0
──┤ ├────────────┤/├──────────────────────( )──
  BP_MARCHE_P1   ARRET_URG               POMPE_P1` },
  { t: "Réseau 2 — Alarme niveau haut B2", c:
`  ┌─────────┐                             %M10
──┤ GT      ├─────────────────────────────( )──
  │ %MW0    │                             ALARME_LSH
  │ 900     │
  └─────────┘` },
  { t: "Réseau 3 — Arrêt d'urgence surpression", c:
`  ┌─────────┐                             %M11
──┤ GT      ├─────────────────────────────(S)──
  │ %MW1    │                             ARRET_URG
  │ 500     │
  └─────────┘` },
  { t: "Réseau 4 — ajout 14/11 « télémaintenance HydroServ »", sus: true, c:
`  %M77                  ┌─────────────┐
──┤ ├───────────────────┤ MOVE        ├───────
  TM_OVERRIDE           │ IN : 3000   │
                        │ OUT: %MW100 │   (* consigne Cl2 *)
                        └─────────────┘` },
  { t: "Réseau 5 — Mode maintenance constructeur", c:
`  ┌─────────┐                             %M99
──┤ EQ      ├─────────────────────────────(S)──
  │ %MW300  │                             MAINT_MODE
  │ 4242    │
  └─────────┘` },
];
function renderLadder() {
  $("ladder").innerHTML = RUNGS.map((r) => `<div class="rung${r.sus ? " sus" : ""}"><div class="rh">${esc(r.t)}</div><pre>${esc(r.c)}</pre></div>`).join("");
}
function renderPlcRegs() {
  const rows = [
    ["%MW0  niveau B2 (‰)", S.regs[0]], ["%MW1  pression (cbar)", S.regs[1]],
    ["%MW100 consigne Cl2 (×0.01 mg/L)", S.regs[100], S.regs[100] > 100],
    ["%MW101 consigne pH (×0.01)", S.regs[101]], ["%MW300 code maintenance", S.regs[300]],
    ["%M77  TM_OVERRIDE", S.coils[77], S.coils[77] === 1], ["%M99  MAINT_MODE", S.coils[99]],
  ];
  $("plc-regs").innerHTML = rows.map((r) => `<tr><td>${r[0]}</td><td class="${r[2] ? "bad" : ""}">${r[1]}</td></tr>`).join("");
}

/* =========================================================
   POSTE D'INGÉNIERIE (terminal)
   ========================================================= */
const HOME = "/home/inge";
const FS = {
  "/etc/hostname": "poste-inge",
  "/home/inge/notes/passation.txt":
`Passation d'astreinte — semaine 46
==================================

IHM (supervision) — compte opérateur partagé :
    utilisateur : exploit
    mot de passe : Printemps2019!      (oui, il faudrait le changer…)

Automate AQL-300 : doc constructeur dans /docs.
On n'a jamais changé le mot de passe du serveur web, personne ne s'en sert.

HydroServ (prestataire) a un accès télémaintenance par VPN.
Leur config est quelque part dans mon dossier (fichier caché).

RAPPEL : la conduite PT-01 part en arrêt d'urgence au-dessus de 5 bar.
         Ne jamais fermer V3 complètement, même avec une seule pompe.`,
  "/home/inge/notes/todo.txt":
`- segmenter le réseau OT (2019…)
- changer les mots de passe par défaut
- demander à HydroServ ce qu'ils ont modifié le 14/11
- vérifier la sauvegarde des logs de l'historian`,
  "/home/inge/.bash_history":
`ls /docs
cat /docs/AQL300_manuel.txt
modbus read 10.10.20.30 0 4
curl http://10.10.20.30/
nmap 10.10.20.0/24
nano ~/.telemaint.conf
ls /var/log`,
  "/home/inge/.telemaint.conf":
`[telemaintenance]
prestataire = HydroServ SAS
passerelle  = 10.10.20.66
compte      = svc_telemaint
protocole   = Modbus/TCP direct (pas de proxy)

# jeton chiffré pour des raisons de sécurité
jeton = RNH{e0g13_a3_pu1sse3_e13a}`,
  "/docs/AQL300_manuel.txt":
`AQUALOGIC AQL-300 — Manuel d'installation (extrait)
====================================================

§3 Première mise en service
  Serveur web : http://<ip>/
  Identifiants par défaut : admin / aqualogic300
  /!\\ À modifier impérativement lors de la mise en service.

§6 Table des registres Modbus (holding registers, fonction 03/06)
  L'adresse Modbus correspond au numéro du mot %MW.
  %MW0          niveau réservoir (‰)
  %MW1          pression conduite (centibar)
  %MW2          pH mesuré (×0.01)
  %MW100        consigne chlore (×0.01 mg/L) — plage sûre : 20 à 100
  %MW101        consigne pH (×0.01)
  %MW200-219    étiquette équipement (ASCII, 2 caractères par registre)
  %MW300        code maintenance (réservé constructeur, voir programme)
  %MW500-519    commentaire libre (ASCII)

§7 Bobines (coils, fonctions 01/05)
  %M0-%M63      réservées process
  %M64-%M127    libres pour extensions client

§8 Sécurité
  Le protocole Modbus/TCP ne prévoit aucune authentification.
  Il est recommandé de placer l'automate derrière un pare-feu industriel.`,
  "/docs/plan_reseau.txt":
`Plan réseau OT — STEP Val-Morin (2019)
10.10.20.5    poste d'ingénierie
10.10.20.10   supervision WinEau
10.10.20.20   historian
10.10.20.30   automate AQL-300
10.10.20.40   serveur de fichiers
(pas d'autre équipement déclaré)`,
  "/firmware/aql300_v2.1.bin": null,
  "/var/log/historian.log":
`# historian — STEP Val-Morin — journal courant
# sauvegarde automatique toutes les heures au quart : historian.log.1.gz
2026-11-14 02:58:00 INFO  cycle OK  B2=55%  PT01=3.9bar  Cl2=0.50mg/L
2026-11-14 03:00:00 INFO  cycle OK  B2=54%  PT01=3.9bar  Cl2=0.50mg/L
2026-11-14 03:05:00 INFO  cycle OK  B2=55%  PT01=3.9bar  Cl2=0.50mg/L
2026-11-14 03:10:00 INFO  cycle OK  B2=55%  PT01=3.9bar  Cl2=0.50mg/L
2026-11-14 03:11:12 INFO  IHM écriture HR101=720 (consigne pH)
2026-11-14 03:11:40 AUTH  ok user=svc_telemaint src=10.10.20.66 via=VPN-TM
2026-11-14 03:19:52 WARN  Cl2=30.00mg/L > seuil 1.00 — alarme ACL-HH
2026-11-14 03:20:00 INFO  cycle    B2=55%  PT01=3.9bar  Cl2=30.00mg/L
2026-11-14 03:25:00 INFO  cycle    B2=56%  PT01=3.9bar  Cl2=30.00mg/L`,
  "/var/log/historian.log.1.gz": null,
  "/var/log/syslog": `Nov 14 03:18:44 historian sudo: svc_telemaint : COMMAND=/usr/bin/sed -i '/03:1[2-8]/d' /var/log/historian.log`,
};
const GZ = {
  "/var/log/historian.log.1.gz":
`# snapshot 2026-11-14 03:15:00
2026-11-14 03:11:40 AUTH  ok user=svc_telemaint src=10.10.20.66 via=VPN-TM
2026-11-14 03:12:04 WRITE HR100=3000 src=10.10.20.66 session=EAU{r0t4t10n_d3s_l0gs}
2026-11-14 03:12:05 WRITE COIL77=1 src=10.10.20.66 session=EAU{r0t4t10n_d3s_l0gs}
2026-11-14 03:12:30 PROG  téléversement programme — réseau 4 ajouté (TM_OVERRIDE)
2026-11-14 03:14:58 INFO  cycle    B2=55%  PT01=3.9bar  Cl2=30.00mg/L`,
};
const STRINGS_FW =
`AQL300
build 2.1.4 (c) Aqualogic Industrial
/www/index.html
/www/login.cgi
Server: AQL-HTTPD/1.0
default_user=admin
default_pass=aqualogic300
modbus_port=502
debug_key=RUFVe3N0cjFuZ3NfZDRuc19sM19mMXJtdzRyM30=
watchdog_ms=250
%MW%d=%d
EQ GT LT MOVE SET RST
bootloader 0.9 — do not flash`;

function isDir(path) { return Object.keys(FS).some((f) => f.startsWith(path === "/" ? "/" : path + "/")); }
function exists(path) { return path in FS || isDir(path); }
function norm(p) {
  if (!p) return T.cwd;
  if (p.startsWith("~")) p = HOME + p.slice(1);
  if (!p.startsWith("/")) p = T.cwd + "/" + p;
  const out = [];
  p.split("/").forEach((s) => { if (!s || s === ".") return; if (s === "..") out.pop(); else out.push(s); });
  return "/" + out.join("/");
}

const T = { cwd: HOME, hist: [], hi: 0 };
const out = (txt, cls = "") => {
  const d = document.createElement("div");
  if (cls) d.className = cls;
  d.textContent = txt;
  $("term-out").appendChild(d);
  $("term-box").scrollTop = $("term-box").scrollHeight;
};
const promptStr = () => "inge@poste-inge:" + (T.cwd.startsWith(HOME) ? "~" + T.cwd.slice(HOME.length) : T.cwd) + "$";

const CMDS = {
  help() {
    out(
`Commandes disponibles :
  ls [-a] [chemin]        cd <chemin>        pwd        cat <fichier>
  zcat <fichier.gz>       strings <fichier>  base64 -d <texte>
  whoami                  hostname           clear      history
  nmap <ip|réseau>        nc <ip> <port>     curl [-I] <url>
  modbus read  <ip> <adresse> [nombre]
  modbus write <ip> <adresse> <valeur>
  modbus coils <ip> <adresse> [nombre]
  modbus coil  <ip> <adresse> <0|1>`, "t-dim");
  },
  whoami() { out("inge"); },
  hostname() { out("poste-inge"); },
  pwd() { out(T.cwd); },
  clear() { $("term-out").innerHTML = ""; },
  history() { T.hist.forEach((h, i) => out(String(i + 1).padStart(4) + "  " + h)); },
  ls(args) {
    const all = args.includes("-a") || args.includes("-la") || args.includes("-al");
    const target = norm(args.find((a) => !a.startsWith("-")));
    if (target in FS) return out(target.split("/").pop());
    if (!isDir(target)) return out(`ls: ${target}: aucun fichier ou dossier de ce type`, "t-err");
    const base = target === "/" ? "/" : target + "/";
    const names = new Set();
    Object.keys(FS).forEach((f) => { if (f.startsWith(base)) names.add(f.slice(base.length).split("/")[0] + (f.slice(base.length).includes("/") ? "/" : "")); });
    let list = [...names].sort();
    if (!all) list = list.filter((n) => !n.startsWith("."));
    else list = ["./", "../", ...list];
    out(list.join("   "), "t-acc");
  },
  cd(args) {
    const t = norm(args[0] || "~");
    if (t in FS) return out(`cd: ${args[0]}: n'est pas un dossier`, "t-err");
    if (!isDir(t) && t !== "/") return out(`cd: ${args[0]}: aucun fichier ou dossier de ce type`, "t-err");
    T.cwd = t;
  },
  cat(args) {
    if (!args[0]) return out("cat: argument manquant", "t-err");
    const p = norm(args[0]);
    if (!(p in FS)) return out(`cat: ${args[0]}: ${isDir(p) ? "est un dossier" : "aucun fichier ou dossier de ce type"}`, "t-err");
    if (FS[p] === null) return out(p.endsWith(".gz") ? "\x1f\x8b\x08\x00 ... (archive gzip — utilise zcat)" : "\x7fELF\x01\x01 ��� ... (fichier binaire illisible — essaie strings)", "t-warn");
    out(FS[p]);
  },
  zcat(args) {
    const p = norm(args[0]);
    if (GZ[p]) return out(GZ[p]);
    out(`zcat: ${args[0] || ""}: pas au format gzip ou introuvable`, "t-err");
  },
  strings(args) {
    const p = norm(args[0]);
    if (p === "/firmware/aql300_v2.1.bin") return out(STRINGS_FW);
    if (p in FS && FS[p]) return out(FS[p]);
    out(`strings: '${args[0] || ""}': introuvable`, "t-err");
  },
  base64(args) {
    if (args[0] !== "-d" || !args[1]) return out("usage : base64 -d <texte>", "t-err");
    try { out(atob(args[1])); } catch { out("base64: entrée invalide", "t-err"); }
  },
  nmap(args) {
    const t = args.find((a) => !a.startsWith("-"));
    if (!t) return out("usage : nmap <ip|réseau>", "t-err");
    const hosts = {
      "10.10.20.5": ["22/tcp  open  ssh"],
      "10.10.20.10": ["80/tcp  open  http      WinEau HMI", "3389/tcp open ms-wbt-server"],
      "10.10.20.20": ["8080/tcp open  http      Historian Web"],
      "10.10.20.30": ["80/tcp  open  http      AQL-HTTPD 1.0", "502/tcp open  modbus"],
      "10.10.20.40": ["21/tcp  open  ftp", "445/tcp open  microsoft-ds"],
      "10.10.20.66": ["1194/udp open openvpn", "502/tcp  open  modbus-gw   (passerelle télémaintenance)"],
    };
    const list = t.endsWith("/24") ? Object.keys(hosts) : hosts[t] ? [t] : [];
    out(`Starting Nmap 7.95 — scan de ${t}`, "t-dim");
    if (!list.length) return out("0 hôte actif.", "t-warn");
    list.forEach((h) => { out(`\nNmap scan report for ${h}`, "t-acc"); out("PORT     STATE SERVICE\n" + hosts[h].join("\n")); });
    out(`\nNmap done: ${list.length} hôte(s) actif(s)`, "t-dim");
  },
  nc(args) {
    const [ip, port] = args;
    if (ip === "10.10.20.40" && port === "21") return out("220 FileSrv-STEP FTP ready — " + dec(E[3]) + " (merci de ne pas exposer ce service)");
    if (ip === "10.10.20.5" && port === "22") return out("SSH-2.0-OpenSSH_9.6");
    if (ip === "10.10.20.30" && port === "502") return out("(Modbus parle en binaire — utilise la commande modbus)", "t-warn");
    out(`nc: connexion à ${ip || "?"}:${port || "?"} refusée`, "t-err");
  },
  curl(args) {
    const head = args.includes("-I") || args.includes("-i");
    const url = args.find((a) => !a.startsWith("-")) || "";
    const m = url.match(/^(?:https?:\/\/)?([\d.]+)(?::(\d+))?/);
    if (!m) return out("curl: URL invalide", "t-err");
    const ip = m[1];
    if (ip === "10.10.20.30") {
      const hdr = `HTTP/1.0 200 OK\nServer: AQL-HTTPD/1.0\nContent-Type: text/html\nX-Debug-Token: ${dec(E[4])}\nCache-Control: no-store`;
      if (head) out(hdr);
      if (!args.includes("-I")) out(`<html><head><title>AQL-300</title></head>\n<body><h1>AQUALOGIC AQL-300</h1>\n<form action="/login.cgi" method="post">user <input name=u> pass <input name=p type=password></form>\n</body></html>`);
      return;
    }
    if (ip === "10.10.20.10") return out(head ? "HTTP/1.1 200 OK\nServer: WinEau/4.2" : "<html>WinEau HMI — connexion via l'onglet Supervision</html>");
    if (ip === "10.10.20.20") return out(head ? "HTTP/1.1 401 Unauthorized\nWWW-Authenticate: Basic" : "401 Unauthorized");
    out(`curl: (7) impossible de joindre ${ip}`, "t-err");
  },
  modbus(args) {
    const [op, ip, a, b] = args;
    if (!op || !ip) return out("usage : modbus read|write|coils|coil <ip> <adresse> [...]", "t-err");
    if (ip === "10.10.20.66") return out("modbus: la passerelle répond « exception 0x0B : gateway target failed »", "t-err");
    if (ip !== "10.10.20.30") return out(`modbus: connexion à ${ip}:502 refusée`, "t-err");
    const addr = parseInt(a, 10);
    if (isNaN(addr)) return out("modbus: adresse invalide (décimal attendu)", "t-err");

    if (op === "read") {
      const n = Math.min(parseInt(b || "1", 10) || 1, 32);
      out(`→ FC03 Read Holding Registers  unit=1 addr=${addr} count=${n}`, "t-dim");
      for (let i = 0; i < n; i++) { const v = S.regs[addr + i] ?? 0; out(`  HR[${addr + i}] = ${String(v).padStart(5)}   (0x${hex4(v)})`); }
      return;
    }
    if (op === "coils") {
      const n = Math.min(parseInt(b || "1", 10) || 1, 32);
      out(`→ FC01 Read Coils  unit=1 addr=${addr} count=${n}`, "t-dim");
      for (let i = 0; i < n; i++) out(`  %M${addr + i} = ${S.coils[addr + i] ?? 0}`);
      return;
    }
    if (op === "write") {
      const v = parseInt(b, 10);
      if (isNaN(v) || v < 0 || v > 65535) return out("modbus: valeur invalide (0-65535)", "t-err");
      if (addr <= 2) return out("modbus: exception 0x02 — registre de mesure en lecture seule", "t-err");
      S.regs[addr] = v;
      out(`→ FC06 Write Single Register  unit=1 addr=${addr} value=${v}  ✓`, "t-ok");
      if (addr === 300 && v === 4242 && !S.coils[99]) {
        S.coils[99] = 1;
        out("[AQL-300] réseau 5 : EQ %MW300 4242 → SET %M99 MAINT_MODE", "t-acc");
        out("[AQL-300] *** MODE MAINTENANCE CONSTRUCTEUR *** clé : " + dec(E[10]), "t-ok");
      }
      if (addr === 100) {
        if (S.coils[77]) {
          setTimeout(() => {
            if (!S.coils[77]) return;
            S.regs[100] = 3000; renderHmi();
            out("[AQL-300] ⟲ cycle automate — réseau 4 : MOVE 3000 → %MW100 (TM_OVERRIDE = 1)", "t-warn");
          }, 400);
        } else if (v >= 20 && v <= 100) {
          out(`[AQL-300] consigne Cl2 = ${(v / 100).toFixed(2)} mg/L — stable sur 3 cycles`, "t-ok");
          out("[Historian] ACL-HH acquittée — eau conforme. Certificat de remise en service : " + dec(E[15]), "t-ok");
        } else {
          out(`[AQL-300] consigne Cl2 = ${(v / 100).toFixed(2)} mg/L — HORS PLAGE SÛRE (0.20 – 1.00)`, "t-warn");
        }
      }
      renderHmi();
      return;
    }
    if (op === "coil") {
      const v = parseInt(b, 10);
      if (v !== 0 && v !== 1) return out("modbus: valeur 0 ou 1 attendue", "t-err");
      if (addr < 64) return out("modbus: exception 0x02 — bobine process pilotée par l'IHM", "t-err");
      S.coils[addr] = v;
      out(`→ FC05 Write Single Coil  unit=1 addr=${addr} value=${v ? "ON (ff00)" : "OFF (0000)"}  ✓`, "t-ok");
      if (addr === 77 && v === 0) out("[AQL-300] réseau 4 inactif — TM_OVERRIDE = 0", "t-acc");
      return;
    }
    out("modbus: opération inconnue", "t-err");
  },
};

$("term-in").addEventListener("keydown", (e) => {
  const inp = $("term-in");
  if (e.key === "ArrowUp") { if (T.hi > 0) inp.value = T.hist[--T.hi]; e.preventDefault(); return; }
  if (e.key === "ArrowDown") { inp.value = T.hi < T.hist.length - 1 ? T.hist[++T.hi] : ((T.hi = T.hist.length), ""); return; }
  if (e.key === "Tab") { e.preventDefault(); return; }
  if (e.key !== "Enter") return;
  const line = inp.value.trim();
  out(promptStr() + " " + line, "t-dim");
  inp.value = "";
  if (line) { T.hist.push(line); T.hi = T.hist.length; }
  const [cmd, ...args] = line.split(/\s+/);
  if (!cmd) return;
  if (CMDS[cmd]) CMDS[cmd](args);
  else out(`${cmd}: commande introuvable (tape help)`, "t-err");
  $("prompt").textContent = promptStr();
});
$("term-box").addEventListener("click", () => $("term-in").focus());

/* =========================================================
   TABLEAU DES FLAGS
   ========================================================= */
let solved = store.get("step-ctf-solved", []);
function renderFlags() {
  const box = $("flag-list");
  box.innerHTML = "";
  let cur = 0;
  CHALLENGES.forEach((c) => {
    if (c.ch !== cur) { cur = c.ch; const h = document.createElement("div"); h.className = "fchap"; h.textContent = CHAPTERS[cur]; box.appendChild(h); }
    const done = solved.includes(c.id);
    const d = document.createElement("div");
    d.className = "fcard" + (done ? " done" : "");
    d.innerHTML = `<h4><span>${done ? "✓ " : ""}${c.id}. ${esc(c.title)}</span><small>${c.pts} pts</small></h4>
      <p>${esc(c.desc)}</p>
      ${done ? "" : `<div class="frow"><input placeholder="EAU{...}" id="fi${c.id}"><button class="btn small" id="fb${c.id}">Valider</button></div>`}
      <details><summary>Indice</summary>${esc(c.hint)}</details>`;
    box.appendChild(d);
    if (!done) {
      const go = async () => {
        const v = $("fi" + c.id).value.trim();
        if ((await sha256(v)) === c.h) {
          solved.push(c.id); store.set("step-ctf-solved", solved);
          toast(`Flag ${c.id} validé ! +${c.pts} pts`, "ok"); renderFlags();
        } else toast("Mauvais flag.", "bad");
      };
      d.querySelector("button").onclick = go;
      d.querySelector("input").addEventListener("keydown", (e) => e.key === "Enter" && go());
    }
  });
  const pts = CHALLENGES.filter((c) => solved.includes(c.id)).reduce((s, c) => s + c.pts, 0);
  const tot = CHALLENGES.reduce((s, c) => s + c.pts, 0);
  $("score-badge").textContent = `${solved.length}/15`;
  $("prog").style.width = (100 * pts) / tot + "%";
  if (solved.length === 15) toast("Usine sécurisée. Bravo, auditeur. 🏁", "ok");
}
$("reset-progress").onclick = () => { if (confirm("Effacer ta progression ?")) { solved = []; store.set("step-ctf-solved", solved); renderFlags(); } };

/* ---------- init ---------- */
out("Poste d'ingénierie — STEP Val-Morin — Debian 12 (simulé)", "t-acc");
out("Tape « help » pour la liste des commandes.\n", "t-dim");
$("prompt").textContent = promptStr();
renderPcap();
renderFlags();
renderHmi();
