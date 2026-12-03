'use strict';

document.addEventListener('DOMContentLoaded', () => {
    if (!local) return;

    const panel = document.createElement('section');
    panel.className = 'panel';
    panel.id = 'guardadas';
    document.querySelector('nav a[href="#guardadas"]').hidden = false;
    const heading = node('h2', 'Evaluaciones guardadas');
    const description = node('p', 'Guarda la evaluación actual en PostgreSQL o recupera una evaluación anterior para seguir revisándola y exportarla.');
    const label = node('label', 'Evaluación existente');
    const picker = document.createElement('select');
    picker.id = 'savedEvaluation';
    label.htmlFor = picker.id;
    const actions = node('div', undefined, 'actions');
    const save = node('button', 'Guardar evaluación');
    const load = node('button', 'Recuperar seleccionada', 'secondary');
    const saveNew = node('button', 'Guardar como nueva', 'secondary');
    const status = node('p', 'Comprobando disponibilidad de PostgreSQL…', 'muted');
    status.setAttribute('role', 'status');
    actions.append(save, load, saveNew);
    panel.append(heading, description, label, picker, actions, status);
    $('export').closest('.panel').after(panel);

    let currentId = null;
    [save, load, saveNew, picker].forEach(control => { control.disabled = true; });

    async function request(url, options) {
        const response = await fetch(url, options);
        const result = await response.json();
        if (!response.ok) throw Error(result.error || `HTTP ${response.status}`);
        return result;
    }

    function showError(error) {
        status.textContent = 'Error de persistencia: ' + error.message;
        status.className = 'warn';
    }

    async function refreshList(selectedId = currentId) {
        const { evaluations } = await request('/evaluations');
        picker.replaceChildren(node('option', 'Selecciona una evaluación'));
        picker.options[0].value = '';
        for (const evaluation of evaluations) {
            const title = evaluation.target || 'Sin sistema especificado';
            const option = node('option', `${title} · ${evaluation.updated_at} · ${evaluation.finding_count} resultado(s)`);
            option.value = evaluation.id;
            picker.append(option);
        }
        picker.value = selectedId || '';
    }

    function restore(snapshot) {
        if (!snapshot || typeof snapshot !== 'object' || Array.isArray(snapshot)) {
            throw Error('La evaluación guardada no tiene un snapshot válido.');
        }
        $('target').value = snapshot.target || '';
        $('scope').value = snapshot.scope || '';
        $('notes').value = snapshot.notes || '';
        state.headers = Array.isArray(snapshot.headers) ? snapshot.headers : [];
        state.lab = Array.isArray(snapshot.lab) ? snapshot.lab : [];
        state.zap = Array.isArray(snapshot.zap) ? snapshot.zap : [];
        state.toolImports = Array.isArray(snapshot.toolImports) ? snapshot.toolImports : [];
        state.reviewLinks = Array.isArray(snapshot.reviewLinks) ? snapshot.reviewLinks : [];
        state.zapReport = snapshot.zapReport && typeof snapshot.zapReport === 'object'
            ? snapshot.zapReport
            : null;
        state.headerSource = snapshot.headerSource || '';
        state.zapSource = snapshot.zapSource || '';
        state.evaluationDate = snapshot.date || '';

        controls.forEach(([ref], index) => {
            const saved = Array.isArray(snapshot.controls)
                ? snapshot.controls.find(control => control.ref === ref)
                : null;
            const select = $('check' + index);
            select.value = saved && ['Pendiente', 'Cumple', 'No cumple', 'No aplica'].includes(saved.status)
                ? saved.status
                : 'Pendiente';
        });

        renderHeaders();
        const labResults = $('labResults');
        labResults.replaceChildren();
        for (const result of state.lab) {
            const item = node('div', undefined, 'result');
            item.append(node('div', result.ref, 'tag'), node('h3', result.name));
            const pair = node('div', undefined, 'pair');
            for (const [title, value, className] of [
                ['Implementación débil', result.weak, 'warn'],
                ['Implementación corregida', result.strong, 'pass']
            ]) {
                const box = node('div');
                box.append(node('strong', title, className), node('span', value));
                pair.append(box);
            }
            item.append(pair, node('p', result.explanation));
            labResults.append(item);
        }

        const zapResults = $('zapResults');
        zapResults.replaceChildren();
        if (state.zap.length) {
            zapResults.append(node('p', `${state.zapSource} · ${state.zap.length} alertas (máx. 500) · pendientes de validación`));
            for (const alert of state.zap) {
                const item = node('div', undefined, 'result');
                item.append(
                    node('div', 'ZAP · ' + alert.risk, 'tag'),
                    node('h3', alert.name),
                    node('p', `Confianza indicada por ZAP: ${alert.confidence} · CWE: ${alert.cwe} · Regla: ${alert.plugin}`)
                );
                zapResults.append(item);
            }
        }
        if (window.decorateZapRows) window.decorateZapRows();
        if (window.renderToolImports) window.renderToolImports();
        stats();
    }

    async function saveEvaluation(asNew = false) {
        const savedSnapshot = snapshot();
        const body = JSON.stringify({ snapshot: savedSnapshot });
        const updating = currentId && !asNew;
        const result = await request(updating ? `/evaluations/${currentId}` : '/evaluations', {
            method: updating ? 'PUT' : 'POST',
            headers: { 'Content-Type': 'application/json' },
            body
        });
        currentId = result.id;
        if (!state.evaluationDate) state.evaluationDate = savedSnapshot.date;
        status.textContent = `Guardada en PostgreSQL · ${result.id}`;
        status.className = 'pass';
        await refreshList();
    }

    save.onclick = () => saveEvaluation().catch(showError);
    saveNew.onclick = () => saveEvaluation(true).catch(showError);
    load.onclick = async () => {
        if (!picker.value) {
            status.textContent = 'Selecciona una evaluación para recuperarla.';
            return;
        }
        try {
            const result = await request(`/evaluations/${picker.value}`);
            restore(result.snapshot);
            currentId = result.id;
            status.textContent = `Recuperada · ${result.id}. Las exportaciones usan esta evaluación.`;
            status.className = 'pass';
        } catch (error) {
            showError(error);
        }
    };

    const resetSession = $('reset').onclick;
    $('reset').onclick = () => {
        const previousNotice = $('notice').textContent;
        $('notice').textContent = '';
        resetSession();
        if ($('notice').textContent === 'Sesión limpiada.') {
            currentId = null;
            state.evaluationDate = '';
            picker.value = '';
        } else {
            $('notice').textContent = previousNotice;
        }
    };

    request('/storage/status').then(async result => {
        if (!result.configured) {
            status.textContent = 'PostgreSQL no configurado; el modo portátil sigue disponible.';
            return;
        }
        [save, load, saveNew, picker].forEach(control => { control.disabled = false; });
        $('mode').textContent = 'LABORATORIO LOCAL · POSTGRESQL ACTIVO';
        status.textContent = 'PostgreSQL disponible.';
        await refreshList();
    }).catch(showError);
});
