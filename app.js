// Простая клиентская логика для прототипа ИС «SecurNet»

let blockedCount = 1;

const incidents = [
  {
    id: "INC-104",
    time: "08:02:14",
    type: "Подбор паролей SSH (Brute-force)",
    ip: "185.220.101.47",
    host: "srv-gateway-01",
    level: "critical",
    status: "open"
  },
  {
    id: "INC-103",
    time: "07:54:09",
    type: "Аномальная выгрузка данных (UEBA)",
    ip: "10.14.22.108",
    host: "db-clickhouse-02",
    level: "critical",
    status: "open"
  },
  {
    id: "INC-102",
    time: "07:41:51",
    type: "Попытка SQL-инъекции",
    ip: "91.134.188.19",
    host: "api-gateway-prod",
    level: "high",
    status: "blocked"
  },
  {
    id: "INC-101",
    time: "07:28:33",
    type: "Сканирование портов сети",
    ip: "10.14.5.73",
    host: "subnet-10.14.0.0/24",
    level: "medium",
    status: "open"
  },
  {
    id: "INC-100",
    time: "07:10:18",
    type: "Изменение прав доступа RBAC",
    ip: "10.14.1.15",
    host: "securnet-iam",
    level: "low",
    status: "closed"
  }
];

const cveList = [
  {
    id: "CVE-2025-3142",
    component: "python-cryptography 41.0.1 (worker-02)",
    cvss: "8.1 (Высокий)",
    desc: "Ошибка проверки сертификатов X.509",
    status: "open"
  },
  {
    id: "CVE-2025-2790",
    component: "OpenSSL 3.0.12 (srv-gateway-01)",
    cvss: "7.5 (Высокий)",
    desc: "Риск отказа в обслуживании при разборе TLS-пакетов",
    status: "open"
  },
  {
    id: "CVE-2024-5018",
    component: "nginx 1.24.0 (api-gateway-prod)",
    cvss: "5.3 (Средний)",
    desc: "Раскрытие версии веб-сервера в заголовках",
    status: "fixed"
  }
];

const levelNames = {
  critical: "Критический",
  high: "Высокий",
  medium: "Средний",
  low: "Низкий"
};

const statusNames = {
  open: "Открыт",
  blocked: "IP заблокирован",
  closed: "Закрыт"
};

// Переключение вкладок
function showTab(tabId, btn) {
  document.querySelectorAll(".tab").forEach(function (el) {
    el.classList.remove("active");
  });
  document.querySelectorAll(".menu-btn").forEach(function (el) {
    el.classList.remove("active");
  });
  document.getElementById("tab-" + tabId).classList.add("active");
  btn.classList.add("active");
}

// Добавление записи в журнал
function addLog(text) {
  const ul = document.getElementById("log-list");
  const li = document.createElement("li");
  const now = new Date().toTimeString().slice(0, 8);
  li.textContent = "[" + now + "] " + text;
  ul.prepend(li);
}

// Обновление счетчиков
function updateStats() {
  const openCount = incidents.filter(function (i) { return i.status === "open"; }).length;
  document.getElementById("stat-total").textContent = incidents.length;
  document.getElementById("stat-open").textContent = openCount;
  document.getElementById("stat-blocked").textContent = blockedCount;
}

// Отрисовка таблицы инцидентов
function renderIncidents() {
  const query = document.getElementById("search").value.toLowerCase();
  const statusFilter = document.getElementById("filter-status").value;
  const tbody = document.getElementById("incidents-tbody");
  tbody.innerHTML = "";

  const filtered = incidents.filter(function (item) {
    const matchText =
      item.id.toLowerCase().includes(query) ||
      item.type.toLowerCase().includes(query) ||
      item.ip.toLowerCase().includes(query) ||
      item.host.toLowerCase().includes(query);
    const matchStatus = statusFilter === "all" || item.status === statusFilter;
    return matchText && matchStatus;
  });

  if (filtered.length === 0) {
    tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;">Ничего не найдено</td></tr>';
    return;
  }

  filtered.forEach(function (item) {
    const tr = document.createElement("tr");
    let buttons = "";

    if (item.status === "open") {
      buttons += `<button class="btn btn-red btn-sm" onclick="blockIp('${item.id}')">Блок IP</button>`;
      buttons += `<button class="btn btn-blue btn-sm" onclick="closeIncident('${item.id}')">Закрыть</button>`;
    } else if (item.status === "blocked") {
      buttons += `<button class="btn btn-gray btn-sm" onclick="unblockIp('${item.id}')">Откат</button>`;
      buttons += `<button class="btn btn-blue btn-sm" onclick="closeIncident('${item.id}')">Закрыть</button>`;
    } else {
      buttons = "—";
    }

    tr.innerHTML =
      "<td>" + item.id + "</td>" +
      "<td>" + item.time + "</td>" +
      "<td>" + item.type + "</td>" +
      "<td>" + item.ip + "</td>" +
      "<td>" + item.host + "</td>" +
      '<td><span class="badge lvl-' + item.level + '">' + levelNames[item.level] + "</span></td>" +
      '<td><span class="st-' + item.status + '">' + statusNames[item.status] + "</span></td>" +
      "<td>" + buttons + "</td>";

    tbody.appendChild(tr);
  });

  updateStats();
}

function blockIp(id) {
  const item = incidents.find(function (x) { return x.id === id; });
  if (!item) return;
  item.status = "blocked";
  blockedCount++;
  addLog("SOAR: заблокирован IP " + item.ip + " по инциденту " + item.id);
  renderIncidents();
}

function unblockIp(id) {
  const item = incidents.find(function (x) { return x.id === id; });
  if (!item) return;
  item.status = "open";
  blockedCount = Math.max(0, blockedCount - 1);
  addLog("Откат: снята блокировка IP " + item.ip + " (" + item.id + ")");
  renderIncidents();
}

function closeIncident(id) {
  const item = incidents.find(function (x) { return x.id === id; });
  if (!item) return;
  item.status = "closed";
  addLog("Инцидент " + item.id + " закрыт оператором");
  renderIncidents();
}

function addTestIncident() {
  const nextId = "INC-" + (100 + incidents.length);
  const randOctet = Math.floor(20 + Math.random() * 200);
  const newItem = {
    id: nextId,
    time: new Date().toTimeString().slice(0, 8),
    type: "Подозрительная сетевая активность (DDoS / SYN-Flood)",
    ip: "45.155.205." + randOctet,
    host: "edge-router-01",
    level: "critical",
    status: "open"
  };
  incidents.unshift(newItem);
  addLog("ТРЕВОГА: обнаружен новый инцидент " + newItem.id + " (" + newItem.ip + ")");
  renderIncidents();
}

function exportJson() {
  const data = {
    system: "SecurNet v1.2",
    exported: new Date().toISOString(),
    incidents: incidents,
    cve: cveList
  };
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const link = document.createElement("a");
  link.href = URL.createObjectURL(blob);
  link.download = "securnet-report.json";
  link.click();
  addLog("Выгружен отчет securnet-report.json");
}

// Таблица уязвимостей CVE
function renderCve() {
  const tbody = document.getElementById("cve-tbody");
  tbody.innerHTML = "";

  cveList.forEach(function (c) {
    const tr = document.createElement("tr");
    const isFixed = c.status === "fixed";
    const actionBtn = isFixed
      ? "Патч установлен"
      : `<button class="btn btn-blue btn-sm" onclick="fixCve('${c.id}')">Исправить</button>`;
    tr.innerHTML =
      "<td><b>" + c.id + "</b></td>" +
      "<td>" + c.component + "</td>" +
      "<td>" + c.cvss + "</td>" +
      "<td>" + c.desc + "</td>" +
      '<td><span class="' + (isFixed ? "st-closed" : "st-open") + '">' + (isFixed ? "Исправлена" : "Активна") + "</span></td>" +
      "<td>" + actionBtn + "</td>";
    tbody.appendChild(tr);
  });
}

function fixCve(id) {
  const item = cveList.find(function (x) { return x.id === id; });
  if (!item) return;
  item.status = "fixed";
  addLog("Применен патч для уязвимости " + item.id);
  renderCve();
}

function rescanCve() {
  addLog("Запущено повторное сканирование уязвимостей (CVE)");
  alert("Сканирование завершено. Новых уязвимостей не найдено.");
}

// Старт при загрузке страницы
window.onload = function () {
  renderIncidents();
  renderCve();
  addLog("Система SecurNet запущена. Подключение к журналу событий активно.");
};
