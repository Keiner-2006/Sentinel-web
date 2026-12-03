'use strict';

document.addEventListener('DOMContentLoaded', () => {
    const section = document.createElement('section');
    section.className = 'panel';
    section.id = 'tool-imports';
    const heading = node('h2', 'Importar resultados de herramientas');
    const description = node(
        'p',
        'Importa reportes JSON de Semgrep, Trivy o Gitleaks ejecutados sobre repositorios propios. Los reportes se procesan solo en Sentinel local; no se ejecutan escaneos desde esta página.'
    );
    const privacyNote = node(
        'p',
        'Para Gitleaks, exporta con redacción habilitada. Sentinel conserva únicamente regla, ruta relativa, revisión y línea; nunca guarda Secret, Match, Fingerprint ni mensajes.'
    );
    privacyNote.className = 'note';

    const toolLabel = node('label', 'Herramienta');
    const tool = document.createElement('select');
    tool.id = 'reportTool';
    for (const [value, label] of [['semgrep', 'Semgrep · código fuente'], ['trivy', 'Trivy · dependencias'], ['gitleaks', 'Gitleaks · secretos']]) {
        const option = node('option', label);
        option.value = value;
        tool.append(option);
    }
    toolLabel.htmlFor = tool.id;

    const versionLabel = node('label', 'Versión de la herramienta (opcional)');
    const version = document.createElement('input');
    version.id = 'reportVersion';
    version.maxLength = 80;
    version.placeholder = 'Ej.: 1.188.0';
    versionLabel.htmlFor = version.id;

    const revisionLabel = node('label', 'Revisión del código (opcional)');
    const revision = document.createElement('input');
    revision.id = 'reportRevision';
    revision.maxLength = 64;
    revision.placeholder = 'SHA del commit (7–64 caracteres hexadecimales)';
    revisionLabel.htmlFor = revision.id;

    const fileLabel = node('label', 'Informe JSON');
    const file = document.createElement('input');
    file.type = 'file';
    file.accept = '.json,application/json';
    file.id = 'toolReport';
    fileLabel.htmlFor = file.id;
    const status = node('p', local ? 'Selecciona un informe JSON para importarlo.' : 'Inicia server.py para habilitar importación de estos reportes.');
    status.id = 'toolImportStatus';
    status.setAttribute('role', 'status');
    const results = document.createElement('div');
    results.id = 'toolImportResults';
    results.setAttribute('aria-live', 'polite');
    const linkButton = node('button', 'Vincular observaciones seleccionadas', 'secondary');
    const linkStatus = node('p', 'Selecciona observaciones de al menos dos herramientas para relacionarlas sin fusionar sus datos.', 'muted');
    linkStatus.id = 'reviewLinkStatus';
    const links = document.createElement('div');
    links.id = 'reviewLinks';
    section.append(heading, description, privacyNote, toolLabel, tool, versionLabel, version,
                   revisionLabel, revision, fileLabel, file, status, results, linkButton, linkStatus, links);

    const zapPanel = document.getElementById('zap-panel');
    zapPanel.after(section);
    const navLink = node('a', 'Informes de herramientas');
    navLink.href = '#tool-imports';
    document.querySelector('nav').insertBefore(navLink, document.querySelector('nav a[href="#controles"]'));

    function selectorFor(finding, toolName) {
        if (!finding || !finding.observation_id) return null;
        const label = node('label', 'Vincular observación');
        const checkbox = document.createElement('input');
        checkbox.type = 'checkbox';
        checkbox.className = 'observation-link';
        checkbox.dataset.observationId = finding.observation_id;
        checkbox.dataset.tool = toolName;
        checkbox.style.width = 'auto';
        label.prepend(checkbox);
        return label;
    }

    function renderRun(run, target) {
        const summary = node('p', `${run.tool} · ${run.status} · ${run.finding_count} resultado(s) · versión ${run.tool_version || 'desconocida'}${run.revision ? ' · revisión ' + run.revision : ''}`);
        target.append(summary);
        for (const diagnostic of run.diagnostics || []) target.append(node('p', diagnostic, 'warn'));
        for (const finding of run.findings || []) {
            const item = node('div', undefined, 'result');
            const location = [finding.path, finding.line ? `línea ${finding.line}` : null].filter(Boolean).join(':');
            const dependency = [finding.ecosystem, finding.package, finding.installed_version, finding.fixed_version]
                .filter(Boolean).join(' · ');
            const parts = [finding.severity, location, dependency, finding.commit ? `commit ${finding.commit}` : null]
                .filter(Boolean).join(' · ');
            item.append(node('div', run.tool.toUpperCase() + ' · ' + (finding.severity || 'Sin clasificar'), 'tag'));
            item.append(node('h3', finding.title || finding.rule || 'Hallazgo'));
            item.append(node('p', `Regla: ${finding.rule || 'No indicada'}${parts ? ' · ' + parts : ''}`));
            const selector = selectorFor(finding, run.tool);
            if (selector) item.append(selector);
            target.append(item);
        }
    }

    function allObservations() {
        const zapFindings = state.zapReport && Array.isArray(state.zapReport.findings)
            ? state.zapReport.findings
            : state.zap || [];
        return [...zapFindings, ...(state.toolImports || []).flatMap(run => run.findings || [])];
    }

    function renderLinks() {
        links.replaceChildren();
        const observations = new Map(allObservations().map(item => [item.observation_id, item]));
        for (const link of state.reviewLinks || []) {
            const details = link.observation_ids.map(id => {
                const item = observations.get(id);
                return item ? `${item.tool || 'zap'}: ${item.rule || item.plugin_id || item.name || 'observación'}` : id;
            });
            links.append(node('div', `${link.id} · ${details.join(' ↔ ')}`, 'result'));
        }
    }

    function renderToolImports() {
        results.replaceChildren();
        for (const run of state.toolImports || []) renderRun(run, results);
        renderLinks();
        stats();
    }
    window.renderToolImports = renderToolImports;
    window.decorateZapRows = () => {
        const rows = [...document.querySelectorAll('#zapResults .result')];
        const findings = state.zap || [];
        rows.forEach((row, index) => {
            const selector = selectorFor(findings[index], 'zap');
            if (selector && !row.querySelector('.observation-link')) row.append(selector);
        });
    };

    linkButton.onclick = () => {
        const selected = [...document.querySelectorAll('.observation-link:checked')];
        const observationIds = selected.map(item => item.dataset.observationId);
        const tools = new Set(selected.map(item => item.dataset.tool));
        if (observationIds.length < 2 || tools.size < 2) {
            linkStatus.textContent = 'Selecciona al menos dos observaciones de herramientas distintas.';
            linkStatus.className = 'warn';
            return;
        }
        if (observationIds.length > 20 || (state.reviewLinks || []).length >= 200) {
            linkStatus.textContent = 'Una vinculación admite hasta 20 observaciones y la evaluación hasta 200 vinculaciones.';
            linkStatus.className = 'warn';
            return;
        }
        const uniqueIds = [...new Set(observationIds)];
        if (uniqueIds.length !== observationIds.length) {
            linkStatus.textContent = 'La selección contiene una observación repetida.';
            linkStatus.className = 'warn';
            return;
        }
        const id = `review-${globalThis.crypto?.randomUUID?.() || Date.now()}`;
        state.reviewLinks = [...(state.reviewLinks || []), { id, observation_ids: uniqueIds }];
        selected.forEach(item => { item.checked = false; });
        linkStatus.textContent = 'Vinculación guardada en la evaluación; las observaciones originales se mantienen independientes.';
        linkStatus.className = 'pass';
        renderLinks();
    };

    async function importReport(selectedTool, selectedFile) {
        if (!local) throw Error('Inicia el servidor local para importar este tipo de informe.');
        if (selectedFile.size > 10 * 1024 * 1024) throw Error('Tamaño máximo: 10 MB.');
        const raw = await selectedFile.text();
        let response;
        try {
            response = await fetch(`/imports/${selectedTool}`, {
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'X-Tool-Version': version.value.trim(),
                    'X-Revision': revision.value.trim()
                },
                body: raw
            });
        } catch {
            throw Error('No se pudo contactar el servidor local.');
        }
        let result;
        try {
            result = await response.json();
        } catch {
            throw Error('El servidor devolvió una respuesta inválida.');
        }
        if (!response.ok) throw Error(result.error || `HTTP ${response.status}`);
        return result;
    }

    file.onchange = async () => {
        const selectedFile = file.files[0];
        if (!selectedFile) return;
        status.textContent = 'Importando y saneando el informe…';
        try {
            const run = await importReport(tool.value, selectedFile);
            state.toolImports = state.toolImports || [];
            state.toolImports.push(run);
            renderToolImports();
            status.textContent = `Importación ${run.status}: ${run.finding_count} resultado(s). El JSON original no se conserva.`;
            status.className = run.status === 'partial' || run.status === 'truncated' ? 'warn' : 'pass';
        } catch (error) {
            status.textContent = 'No se pudo importar: ' + error.message;
            status.className = 'warn';
        } finally {
            file.value = '';
        }
    };

    const legacyZapHandler = $('zap').onchange;
    if (local) {
        $('zap').onchange = async () => {
            const selectedFile = $('zap').files[0];
            if (!selectedFile) return;
            const zapStatus = $('zapResults');
            zapStatus.replaceChildren(node('p', 'Importando y saneando el informe ZAP…'));
            try {
                const run = await importReport('zap', selectedFile);
                state.zapReport = run;
                state.zapSource = `ZAP JSON · ${run.status} · ${run.source_sites} sitio(s)`;
                state.zap = run.findings.map(finding => ({
                    tool: 'zap',
                    observation_id: finding.observation_id,
                    name: finding.title,
                    risk: finding.severity,
                    confidence: finding.confidence,
                    cwe: finding.cwe || 'No indicado',
                    plugin: finding.plugin_id || 'No indicado'
                }));
                if (run.truncated) {
                    zapStatus.append(node('p', 'Informe truncado: se conservaron las primeras 500 alertas.', 'warn'));
                } else {
                    zapStatus.replaceChildren();
                }
                for (const finding of run.findings) {
                    const item = node('div', undefined, 'result');
                    item.append(node('div', `ZAP · ${finding.severity}`, 'tag'),
                                node('h3', finding.title),
                                node('p', `Confianza: ${finding.confidence} · CWE: ${finding.cwe || 'No indicado'} · Regla: ${finding.plugin_id || 'No indicado'}`));
                    zapStatus.append(item);
                }
                window.decorateZapRows();
                stats();
            } catch (error) {
                zapStatus.replaceChildren(node('p', 'No se pudo importar: ' + error.message, 'warn'));
            } finally {
                $('zap').value = '';
            }
        };
    } else {
        $('zap').onchange = legacyZapHandler;
    }
    $('sampleZap').addEventListener('click', () => setTimeout(window.decorateZapRows, 0));
    if (!local) $('zap').addEventListener('change', () => setTimeout(window.decorateZapRows, 0));

    $('reset').addEventListener('click', () => {
        setTimeout(() => {
            if ($('notice').textContent === 'Sesión limpiada.') {
                state.toolImports = [];
                state.zapReport = null;
                state.reviewLinks = [];
                renderToolImports();
            }
        }, 0);
    });
});
