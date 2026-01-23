const DATASAR_URL = "https://cdn.jsdelivr.net/npm/@datastar/core/+esm";
try {
    const mod = await import(DATASAR_URL);
    if (typeof mod.start === 'function') {
        mod.start();
    }
} catch (err) {
    console.warn('Datastar failed to load; continuing without it.', err);
}

const toggleButtons = document.querySelectorAll('[data-toggle-secret]');
toggleButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
        const area = btn.closest('.secret-box')?.querySelector('.secret-value');
        if (!area) return;
        const hidden = area.getAttribute('data-hidden') === 'true';
        area.setAttribute('data-hidden', hidden ? 'false' : 'true');
        btn.textContent = hidden ? 'Hide' : 'Show';
    });
});
const copyButtons = document.querySelectorAll('[data-copy-secret]');
copyButtons.forEach((btn) => {
    btn.addEventListener('click', async () => {
        const area = btn.closest('.secret-box')?.querySelector('.secret-value');
        if (!area) return;
        await navigator.clipboard.writeText(area.value);
        btn.textContent = 'Copied';
        setTimeout(() => (btn.textContent = 'Copy'), 1200);
    });
});
const tokenCopy = document.querySelector('[data-copy-token]');
if (tokenCopy) {
    tokenCopy.addEventListener('click', async () => {
        const token = document.querySelector('[data-token] code')?.textContent || '';
        await navigator.clipboard.writeText(token);
        tokenCopy.textContent = 'Copied';
        setTimeout(() => (tokenCopy.textContent = 'Copy'), 1200);
    });
}
