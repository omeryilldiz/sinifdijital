/**
 * Sınıf Dijital — Ortak Admin Sürükle-Bırak & Yukarı/Aşağı Sıralama Modülü
 * Kullanım: window.initAdminSortable({ tbodyId, reorderUrl, statusId, resetBtnId })
 */
(function (window, document) {
  'use strict';

  window.initAdminSortable = function (opts) {
    var tbody = document.getElementById(opts.tbodyId);
    if (!tbody) return;

    var statusEl = opts.statusId ? document.getElementById(opts.statusId) : null;
    var resetBtn = opts.resetBtnId ? document.getElementById(opts.resetBtnId) : null;
    var reorderUrl = opts.reorderUrl;
    var csrfMeta = document.querySelector('meta[name="csrf-token"]');
    var csrfToken = csrfMeta ? csrfMeta.getAttribute('content') : '';

    var statusTimer = null;
    function showStatus(text, isError) {
      if (!statusEl) return;
      statusEl.classList.remove('d-none', 'text-success', 'text-danger');
      statusEl.classList.add(isError ? 'text-danger' : 'text-success');
      statusEl.innerHTML =
        (isError
          ? '<i class="bi bi-exclamation-circle-fill me-1"></i>'
          : '<i class="bi bi-check-circle-fill me-1"></i>') + text;
      clearTimeout(statusTimer);
      statusTimer = setTimeout(function () {
        statusEl.classList.add('d-none');
      }, 2800);
    }

    function refreshBadgesAndButtons() {
      var rows = Array.from(tbody.querySelectorAll('tr.sortable-row'));
      rows.forEach(function (row, idx) {
        var badge = row.querySelector('.order-badge');
        if (badge) badge.textContent = String(idx + 1);
        var upBtn = row.querySelector('.move-up-btn');
        var downBtn = row.querySelector('.move-down-btn');
        if (upBtn) upBtn.disabled = (idx === 0);
        if (downBtn) downBtn.disabled = (idx === rows.length - 1);
      });
    }

    function saveCurrentOrder() {
      var ids = Array.from(tbody.querySelectorAll('tr.sortable-row'))
        .map(function (row) {
          return parseInt(row.getAttribute('data-item-id'), 10);
        })
        .filter(Boolean);

      fetch(reorderUrl, {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-CSRFToken': csrfToken
        },
        body: JSON.stringify({ order: ids })
      })
        .then(function (r) { return r.json(); })
        .then(function (data) {
          if (data && data.success) {
            showStatus(data.message || 'Sıralama kaydedildi', false);
          } else {
            showStatus((data && data.message) || 'Kaydedilemedi', true);
          }
        })
        .catch(function () {
          showStatus('Bağlantı hatası', true);
        });
    }

    // Yukarı / Aşağı butonları
    tbody.addEventListener('click', function (e) {
      var upBtn = e.target.closest('.move-up-btn');
      var downBtn = e.target.closest('.move-down-btn');
      if (!upBtn && !downBtn) return;

      var row = e.target.closest('tr.sortable-row');
      if (!row) return;

      if (upBtn && row.previousElementSibling) {
        tbody.insertBefore(row, row.previousElementSibling);
        refreshBadgesAndButtons();
        saveCurrentOrder();
      } else if (downBtn && row.nextElementSibling) {
        tbody.insertBefore(row.nextElementSibling, row);
        refreshBadgesAndButtons();
        saveCurrentOrder();
      }
    });

    // HTML5 Sürükle-Bırak
    var draggedRow = null;

    tbody.addEventListener('dragstart', function (e) {
      var row = e.target.closest('tr.sortable-row');
      if (!row) return;
      draggedRow = row;
      row.classList.add('dragging');
      if (e.dataTransfer) {
        e.dataTransfer.effectAllowed = 'move';
        e.dataTransfer.setData('text/plain', row.getAttribute('data-item-id') || '');
      }
    });

    tbody.addEventListener('dragover', function (e) {
      if (!draggedRow) return;
      e.preventDefault();
      var targetRow = e.target.closest('tr.sortable-row');
      tbody.querySelectorAll('tr.drag-over').forEach(function (r) { r.classList.remove('drag-over'); });
      if (targetRow && targetRow !== draggedRow) {
        targetRow.classList.add('drag-over');
      }
    });

    tbody.addEventListener('dragleave', function (e) {
      var targetRow = e.target.closest('tr.sortable-row');
      if (targetRow) targetRow.classList.remove('drag-over');
    });

    tbody.addEventListener('drop', function (e) {
      if (!draggedRow) return;
      e.preventDefault();
      var targetRow = e.target.closest('tr.sortable-row');
      tbody.querySelectorAll('tr.drag-over').forEach(function (r) { r.classList.remove('drag-over'); });
      if (targetRow && targetRow !== draggedRow) {
        var rect = targetRow.getBoundingClientRect();
        var dropAfter = (e.clientY - rect.top) > (rect.height / 2);
        if (dropAfter && targetRow.nextElementSibling) {
          tbody.insertBefore(draggedRow, targetRow.nextElementSibling);
        } else if (dropAfter) {
          tbody.appendChild(draggedRow);
        } else {
          tbody.insertBefore(draggedRow, targetRow);
        }
        refreshBadgesAndButtons();
        saveCurrentOrder();
      }
    });

    tbody.addEventListener('dragend', function () {
      if (draggedRow) draggedRow.classList.remove('dragging');
      tbody.querySelectorAll('tr.drag-over').forEach(function (r) { r.classList.remove('drag-over'); });
      draggedRow = null;
    });

    // Varsayılan sıraya döndür
    if (resetBtn) {
      resetBtn.addEventListener('click', function () {
        fetch(reorderUrl, {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'X-CSRFToken': csrfToken
          },
          body: JSON.stringify({ reset: true })
        })
          .then(function (r) { return r.json(); })
          .then(function (data) {
            if (data && data.success) {
              window.location.reload();
            } else {
              showStatus('Sıfırlanamadı', true);
            }
          })
          .catch(function () {
            showStatus('Bağlantı hatası', true);
          });
      });
    }
  };
})(window, document);
