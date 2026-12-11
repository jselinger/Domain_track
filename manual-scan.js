document.querySelectorAll('form.manual-scan').forEach(form => {
  form.addEventListener('submit', async event => {
    event.preventDefault();
    const buttons = [...document.querySelectorAll('form.manual-scan button')];
    const status = form.querySelector('.scan-status');
    buttons.forEach(b => b.disabled = true);
    status.textContent = ' Scanning DNS and RDAP…';
    try {
      const response = await fetch(form.action, {method:'POST', body:new FormData(form), credentials:'same-origin', cache:'no-store'});
      const result = await response.json();
      status.textContent = ' ' + result.message;
      if(response.ok) {
        const link = document.createElement('a'); link.href = location.href; link.textContent = ' Refresh results'; status.append(link);
        if(result.success) location.reload();
      }
    } catch(e) { status.textContent = ' Scan response unavailable. Check logs and refresh before retrying.'; }
    finally {buttons.forEach(b => b.disabled = false);}
  });
});
