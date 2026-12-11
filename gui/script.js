
const domainInput = document.getElementById("domain");
const recordTypeInput = document.getElementById("recordType");
const lookupButton = document.getElementById("lookupBtn");

let latestStats = null;
let statsReceivedAt = 0;


/* =========================================
   DNS LOOKUP
   ========================================= */

async function lookupDomain() {
    const domain = domainInput.value.trim();
    const type = recordTypeInput.value;

    const empty = document.getElementById("emptyState");
    const results = document.getElementById("resultContent");
    const status = document.getElementById("resultStatus");

    if (!domain) {
        alert("Please enter a domain name.");
        domainInput.focus();
        return;
    }

    lookupButton.disabled = true;
    lookupButton.innerHTML = "⟳ Resolving...";
    status.textContent = "PROCESSING";

    empty.classList.add("hidden");
    results.classList.remove("hidden");

    results.innerHTML = `
        <div class="message">
            Sending DNS query to local resolver...
        </div>
    `;

    try {
        const response = await fetch("/api/lookup", {
            method: "POST",
            headers: {
                "Content-Type": "application/json"
            },
            body: JSON.stringify({
                domain: domain,
                type: type
            })
        });

        const data = await response.json();

        if (!response.ok || !data.success) {
            throw new Error(data.error || "DNS lookup failed.");
        }

        status.textContent = "QUERY SUCCESSFUL";

        if (!data.records || data.records.length === 0) {
            results.innerHTML = `
                <div class="message">
                    ${escapeHTML(data.message || "No supported DNS records were found.")}
                </div>
            `;
            return;
        }

        results.innerHTML = data.records.map((record, index) => `
            <article class="record" style="animation-delay:${index * 0.08}s">

                <div class="record-top">
                    <span>${escapeHTML(record.name)}</span>
                    <span class="record-type">${escapeHTML(record.type)}</span>
                </div>

                <div class="record-value">
                    ${escapeHTML(record.value)}
                </div>

                <div class="record-ttl">
                    ◷ Time To Live: ${Number(record.ttl)} seconds
                </div>

            </article>
        `).join("");

        // Refresh cache statistics after lookup.
        await loadCacheStats();

    } catch (error) {
        status.textContent = "QUERY FAILED";

        results.innerHTML = `
            <div class="message error-message">
                ⚠ ${escapeHTML(error.message)}
            </div>
        `;

    } finally {
        lookupButton.disabled = false;

        lookupButton.innerHTML = `
            <span>⌕</span> Resolve Domain <b>→</b>
        `;
    }
}


/* =========================================
   CACHE STATISTICS
   ========================================= */

async function loadCacheStats() {
    try {
        const response = await fetch("/api/stats", {
            cache: "no-store"
        });

        if (!response.ok) {
            throw new Error("C resolver statistics are not available.");
        }

        const data = await response.json();

        if (!data.available) {
            throw new Error(data.message || "Waiting for C backend.");
        }

        latestStats = data;
        statsReceivedAt = Date.now();

        renderCacheStats(data);
        renderHashTable(data);
        renderLRU(data);
        renderTTL(data);

        setBackendStatus(true);

    } catch (error) {
        setBackendStatus(false);
    }
}


/* =========================================
   CACHE MONITOR
   ========================================= */

function renderCacheStats(data) {
    document.getElementById("cacheHits").textContent =
        formatNumber(data.hits);

    document.getElementById("cacheMisses").textContent =
        formatNumber(data.misses);

    document.getElementById("cacheEvictions").textContent =
        formatNumber(data.evictions);

    document.getElementById("cacheExpired").textContent =
        formatNumber(data.expired);

    const used = Number(data.used) || 0;
    const capacity = Number(data.capacity) || 128;

    document.getElementById("capacityText").textContent =
        `${used} / ${capacity}`;

    const percentage = capacity > 0
        ? Math.min((used / capacity) * 100, 100)
        : 0;

    document.getElementById("capacityBar").style.width =
        `${percentage}%`;

    const updated = new Date(Number(data.generated_at) * 1000);

    document.getElementById("lastUpdate").textContent =
        `Last backend update: ${updated.toLocaleTimeString()}`;
}


/* =========================================
   HASH TABLE VISUALIZATION
   ========================================= */

function renderHashTable(data) {
    const buckets = Array.isArray(data.buckets) ? data.buckets : [];
    const entries = Array.isArray(data.entries) ? data.entries : [];

    document.getElementById("hashEntries").textContent =
        `${data.used} / ${data.capacity}`;

    document.getElementById("hashBuckets").textContent =
        buckets.length;

    const visual = document.getElementById("bucketVisual");

    if (!buckets.length) {
        visual.innerHTML = `
            <div class="algorithm-empty">
                No bucket information available
            </div>
        `;
        return;
    }

    // Group the actual C cache entries by their exported hash index.
    const entriesByBucket = new Map();

    entries.forEach(entry => {
        const bucketIndex = Number(entry.bucket);

        if (!Number.isInteger(bucketIndex) ||
            bucketIndex < 0 ||
            bucketIndex >= buckets.length) {
            return;
        }

        if (!entriesByBucket.has(bucketIndex)) {
            entriesByBucket.set(bucketIndex, []);
        }

        entriesByBucket.get(bucketIndex).push(entry);
    });

    visual.innerHTML = buckets.map((rawCount, index) => {
        const count = Number(rawCount) || 0;
        const bucketEntries = entriesByBucket.get(index) || [];
        const hasCollision = count > 1;

        const domains = bucketEntries.length
            ? bucketEntries.map(entry => {
                const remaining = getRemainingTTL(entry, data);
                return `
                    <span class="bucket-domain" title="${escapeHTML(entry.domain)} · ${getRecordTypeName(entry.type)} · TTL ${remaining}s">
                        ${escapeHTML(entry.domain)}
                        <small>${getRecordTypeName(entry.type)} · ${remaining}s</small>
                    </span>
                `;
            }).join("")
            : "";

        const title = bucketEntries.length
            ? `Bucket ${index}: ${count} entr${count === 1 ? "y" : "ies"} — ${bucketEntries.map(entry => entry.domain).join(", ")}`
            : `Bucket ${index}: empty`;

        return `
            <div
                class="bucket-cell ${count > 0 ? "bucket-active" : "bucket-empty"} ${hasCollision ? "bucket-collision" : ""}"
                title="${escapeHTML(title)}"
                data-bucket="${index}"
                aria-label="${escapeHTML(title)}"
            >
                <div class="bucket-cell-heading">
                    <span class="bucket-index">#${index}</span>
                    <span class="bucket-count">${count}</span>
                </div>
                ${domains ? `<div class="bucket-domains">${domains}</div>` : ""}
                ${hasCollision ? `<span class="collision-label">COLLISION · ${count}</span>` : ""}
            </div>
        `;
    }).join("");

    const occupied = buckets.reduce(
        (total, count) => total + (Number(count) > 0 ? 1 : 0),
        0
    );
    const collisions = buckets.reduce(
        (total, count) => total + (Number(count) > 1 ? 1 : 0),
        0
    );

    const caption = document.getElementById("hashTableCaption");
    if (caption) {
        caption.textContent =
            `${occupied} occupied buckets · ${collisions} collision buckets · all ${buckets.length} indexes shown`;
    }
}

/* =========================================
   LRU VISUALIZATION
   ========================================= */

function renderLRU(data) {
    const container = document.getElementById("lruList");

    const entries = Array.isArray(data.lru)
        ? data.lru
        : [];

    if (!entries.length) {
        container.innerHTML = `
            <div class="algorithm-empty">
                No cached entries yet
            </div>
        `;
        return;
    }

    container.innerHTML = entries.map((domain, index) => {
        let positionClass = "";

        if (index === 0) {
            positionClass = "mru-entry";
        } else if (index === entries.length - 1) {
            positionClass = "lru-entry";
        }

        return `
            <div class="lru-entry ${positionClass}">
                <span class="lru-index">${index + 1}</span>

                <span class="lru-domain">
                    ${escapeHTML(domain)}
                </span>

                <span class="lru-position">
                    ${index === 0
                        ? "MRU"
                        : index === entries.length - 1
                            ? "LRU"
                            : "CACHED"}
                </span>
            </div>
        `;
    }).join("");
}


/* =========================================
   TTL VISUALIZATION
   ========================================= */

function renderTTL(data) {
    const container = document.getElementById("ttlList");

    const entries = Array.isArray(data.entries)
        ? data.entries
        : [];

    if (!entries.length) {
        container.innerHTML = `
            <div class="algorithm-empty">
                No TTL records available
            </div>
        `;
        return;
    }

    container.innerHTML = entries.map(entry => {
        const remaining = getRemainingTTL(entry, data);

        const original = Math.max(Number(entry.ttl) || 0, 1);

        const percentage = Math.min(
            (remaining / original) * 100,
            100
        );

        return `
            <div class="ttl-entry">

                <div class="ttl-entry-heading">
                    <span>${escapeHTML(entry.domain)}</span>
                    <strong>${remaining}s</strong>
                </div>

                <div class="ttl-track">
                    <div
                        class="ttl-progress"
                        style="width:${percentage}%"
                    ></div>
                </div>

                <small>
                    ${getRecordTypeName(entry.type)}
                    · Bucket ${Number(entry.bucket)}
                </small>

            </div>
        `;
    }).join("");
}


function getRemainingTTL(entry, data) {
    const initialTTL = Number(entry.ttl) || 0;
    const generatedAt = Number(data.generated_at) || 0;

    const elapsedSinceSnapshot = Math.max(
        0,
        Math.floor(Date.now() / 1000 - generatedAt)
    );

    return Math.max(0, initialTTL - elapsedSinceSnapshot);
}


function getRecordTypeName(type) {
    const types = {
        1: "A",
        28: "AAAA",
        5: "CNAME"
    };

    return types[type] || `TYPE ${type}`;
}


/* =========================================
   BACKEND STATUS
   ========================================= */

function setBackendStatus(connected) {
    const status = document.getElementById("cacheConnection");

    if (connected) {
        status.textContent = "C BACKEND CONNECTED";
        status.classList.add("connected");
        status.classList.remove("disconnected");
    } else {
        status.textContent = "WAITING FOR C BACKEND";
        status.classList.remove("connected");
        status.classList.add("disconnected");
    }
}


/* =========================================
   HELPERS
   ========================================= */

function formatNumber(value) {
    return (Number(value) || 0).toLocaleString();
}


function escapeHTML(value) {
    return String(value).replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);
}


/* =========================================
   AUTOMATIC REFRESH
   ========================================= */

domainInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
        lookupDomain();
    }
});

loadCacheStats();

// Refresh the real backend data every second.
setInterval(loadCacheStats, 1000);
