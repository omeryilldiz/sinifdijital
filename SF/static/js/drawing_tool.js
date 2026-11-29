/**
 * Sınıf Dijital — Vektör (Stroke) Tabanlı Soru Çizim Motoru
 * - Sıfır dış bağımlılık, Pointer Events (mouse / dokunmatik / kalem)
 * - Normalize koordinatlar (0..1): ekran dönüşünde/resize'da çizim silinmez, Retina keskin
 * - Soru bazlı çizim hafızası (setQuestion)
 * - Kalem, Fosforlu (Highlighter), Geniş Silgi, Undo/Redo, Tek nokta desteği
 * - Kompakt ana çubuk + üste açılır stil menüsü (popover)
 */
(function (window, document) {
  'use strict';

  var PEN_SIZES = { sm: 2, md: 3.5, lg: 6 };
  var HIGHLIGHTER_SIZES = { sm: 14, md: 20, lg: 28 };
  var ERASER_SIZES = { sm: 16, md: 26, lg: 38 };

  var SFDrawingTool = {
    canvas: null,
    ctx: null,
    currentSurface: null,
    currentKey: 'default',
    store: {},

    isOpen: false,
    isPopoverOpen: false,
    isDrawing: false,
    tool: 'pen', // 'pen' | 'highlighter' | 'eraser'
    lastDrawTool: 'pen', // 'pen' | 'highlighter'
    penColor: '#1e293b',
    highlighterColor: '#facc15',
    sizeKey: 'md', // 'sm' | 'md' | 'lg'
    activeStroke: null,
    activePointerId: null,
    resizeObserver: null,
    _initialized: false,

    init: function (initialKey) {
      if (this._initialized) return;
      this._initialized = true;

      this.canvas = document.createElement('canvas');
      this.canvas.id = 'sfDrawingCanvas';
      this.canvas.className = 'sf-drawing-canvas';
      this.ctx = this.canvas.getContext('2d');

      this._bindUIEvents();
      this._bindCanvasEvents();
      this._bindKeyboardEvents();

      var self = this;
      window.addEventListener('resize', function () {
        self.resizeCanvas();
      });

      if (typeof ResizeObserver !== 'undefined') {
        this.resizeObserver = new ResizeObserver(function () {
          self.resizeCanvas();
        });
      }

      var startKey = initialKey;
      if (!startKey) {
        var firstSurface = document.querySelector('.drawing-surface');
        startKey = firstSurface ? (firstSurface.getAttribute('data-question-key') || 'default') : 'default';
      }
      this.setQuestion(String(startKey));
      this._syncUI();
    },

    _getBucket: function (key) {
      if (!this.store[key]) {
        this.store[key] = { strokes: [], redoStack: [] };
      }
      return this.store[key];
    },

    setQuestion: function (questionKey) {
      var key = String(questionKey || 'default');
      this.currentKey = key;
      this.isDrawing = false;
      this.activeStroke = null;
      this.activePointerId = null;
      this.togglePopover(false);

      var surface = document.querySelector('.drawing-surface[data-question-key="' + key + '"]') ||
                    document.querySelector('.drawing-surface');
      if (!surface) return;

      if (this.currentSurface && this.currentSurface !== surface) {
        this.currentSurface.classList.remove('drawing-active');
        if (this.resizeObserver) {
          this.resizeObserver.unobserve(this.currentSurface);
        }
      }

      this.currentSurface = surface;
      if (this.canvas.parentElement !== surface) {
        surface.appendChild(this.canvas);
      }

      if (this.resizeObserver) {
        this.resizeObserver.observe(surface);
      }

      this.currentSurface.classList.toggle('drawing-active', this.isOpen);
      this.canvas.classList.toggle('active', this.isOpen);
      this._updateCanvasCursor();

      var self = this;
      window.requestAnimationFrame(function () {
        self.resizeCanvas();
        self._syncHistoryButtons();
      });
    },

    toggle: function (forceState) {
      var next = typeof forceState === 'boolean' ? forceState : !this.isOpen;
      this.isOpen = next;
      if (!this.isOpen) {
        this.togglePopover(false);
      }

      var dock = document.getElementById('sfDrawingDock');
      var fab = document.getElementById('sfDrawingFab');

      if (dock) dock.classList.toggle('show', this.isOpen);
      if (fab) {
        fab.classList.toggle('active', this.isOpen);
        fab.setAttribute('aria-pressed', this.isOpen ? 'true' : 'false');
      }
      if (this.currentSurface) {
        this.currentSurface.classList.toggle('drawing-active', this.isOpen);
      }
      if (this.canvas) {
        this.canvas.classList.toggle('active', this.isOpen);
      }
      this._updateCanvasCursor();
      if (this.isOpen) {
        this.resizeCanvas();
      }
    },

    togglePopover: function (forceState) {
      var next = typeof forceState === 'boolean' ? forceState : !this.isPopoverOpen;
      this.isPopoverOpen = next;

      var popover = document.getElementById('sfDrawingPopover');
      var styleBtn = document.getElementById('sfDrawingStyleBtn');
      if (popover) popover.classList.toggle('open', this.isPopoverOpen);
      if (styleBtn) {
        styleBtn.classList.toggle('popover-open', this.isPopoverOpen);
        styleBtn.setAttribute('aria-expanded', this.isPopoverOpen ? 'true' : 'false');
      }
    },

    setTool: function (toolName) {
      if (['pen', 'highlighter', 'eraser'].indexOf(toolName) === -1) return;
      this.tool = toolName;
      if (toolName === 'pen' || toolName === 'highlighter') {
        this.lastDrawTool = toolName;
      } else {
        this.togglePopover(false);
      }
      this._updateCanvasCursor();
      this._syncUI();
    },

    setColor: function (color) {
      if (this.tool === 'eraser') {
        this.tool = this.lastDrawTool;
      }
      if (this.tool === 'highlighter') {
        this.highlighterColor = color;
      } else {
        this.penColor = color;
      }
      this._updateCanvasCursor();
      this._syncUI();
    },

    setSize: function (sizeKey) {
      if (!PEN_SIZES[sizeKey]) return;
      this.sizeKey = sizeKey;
      this._syncUI();
    },

    _getActiveColor: function () {
      var effectiveTool = this.tool === 'eraser' ? this.lastDrawTool : this.tool;
      return effectiveTool === 'highlighter' ? this.highlighterColor : this.penColor;
    },

    _getActiveLineWidth: function () {
      if (this.tool === 'highlighter') return HIGHLIGHTER_SIZES[this.sizeKey] || 20;
      if (this.tool === 'eraser') return ERASER_SIZES[this.sizeKey] || 26;
      return PEN_SIZES[this.sizeKey] || 3.5;
    },

    _updateCanvasCursor: function () {
      if (!this.canvas) return;
      this.canvas.classList.toggle('mode-pen', this.isOpen && this.tool === 'pen');
      this.canvas.classList.toggle('mode-highlighter', this.isOpen && this.tool === 'highlighter');
      this.canvas.classList.toggle('mode-eraser', this.isOpen && this.tool === 'eraser');
    },

    resizeCanvas: function () {
      if (!this.canvas || !this.currentSurface) return;
      var rect = this.currentSurface.getBoundingClientRect();
      var cssW = Math.max(1, Math.round(rect.width));
      var cssH = Math.max(1, Math.round(rect.height));
      var dpr = Math.min(window.devicePixelRatio || 1, 3);

      var targetW = Math.round(cssW * dpr);
      var targetH = Math.round(cssH * dpr);

      if (this.canvas.width !== targetW || this.canvas.height !== targetH) {
        this.canvas.width = targetW;
        this.canvas.height = targetH;
      }
      this.redraw();
    },

    _getNormalizedPoint: function (e) {
      var rect = this.canvas.getBoundingClientRect();
      var w = rect.width || 1;
      var h = rect.height || 1;
      return {
        x: (e.clientX - rect.left) / w,
        y: (e.clientY - rect.top) / h
      };
    },

    _drawStroke: function (stroke, cssW, cssH, dpr) {
      if (!stroke || !stroke.points || stroke.points.length === 0) return;
      var ctx = this.ctx;
      ctx.save();
      ctx.scale(dpr, dpr);

      if (stroke.tool === 'eraser') {
        ctx.globalCompositeOperation = 'destination-out';
        ctx.globalAlpha = 1;
        ctx.strokeStyle = '#000000';
        ctx.fillStyle = '#000000';
      } else if (stroke.tool === 'highlighter') {
        ctx.globalCompositeOperation = 'source-over';
        ctx.globalAlpha = 0.34;
        ctx.strokeStyle = stroke.color;
        ctx.fillStyle = stroke.color;
      } else {
        ctx.globalCompositeOperation = 'source-over';
        ctx.globalAlpha = 1;
        ctx.strokeStyle = stroke.color;
        ctx.fillStyle = stroke.color;
      }

      ctx.lineWidth = stroke.width;
      ctx.lineCap = 'round';
      ctx.lineJoin = 'round';

      var pts = stroke.points;
      if (pts.length === 1) {
        ctx.beginPath();
        ctx.arc(pts[0].x * cssW, pts[0].y * cssH, stroke.width / 2, 0, Math.PI * 2);
        ctx.fill();
        ctx.restore();
        return;
      }

      ctx.beginPath();
      ctx.moveTo(pts[0].x * cssW, pts[0].y * cssH);

      if (pts.length === 2) {
        ctx.lineTo(pts[1].x * cssW, pts[1].y * cssH);
      } else {
        for (var i = 1; i < pts.length - 1; i++) {
          var cx = pts[i].x * cssW;
          var cy = pts[i].y * cssH;
          var nx = pts[i + 1].x * cssW;
          var ny = pts[i + 1].y * cssH;
          ctx.quadraticCurveTo(cx, cy, (cx + nx) / 2, (cy + ny) / 2);
        }
        var last = pts[pts.length - 1];
        ctx.lineTo(last.x * cssW, last.y * cssH);
      }

      ctx.stroke();
      ctx.restore();
    },

    redraw: function () {
      if (!this.canvas || !this.ctx || !this.currentSurface) return;
      var dpr = Math.min(window.devicePixelRatio || 1, 3);
      var cssW = this.canvas.width / dpr;
      var cssH = this.canvas.height / dpr;

      this.ctx.save();
      this.ctx.globalCompositeOperation = 'source-over';
      this.ctx.globalAlpha = 1;
      this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
      this.ctx.restore();

      var bucket = this._getBucket(this.currentKey);
      for (var i = 0; i < bucket.strokes.length; i++) {
        var item = bucket.strokes[i];
        if (item.type === 'clear') {
          this.ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
        } else {
          this._drawStroke(item, cssW, cssH, dpr);
        }
      }

      if (this.activeStroke) {
        this._drawStroke(this.activeStroke, cssW, cssH, dpr);
      }
    },

    undo: function () {
      var bucket = this._getBucket(this.currentKey);
      if (bucket.strokes.length === 0) return;
      bucket.redoStack.push(bucket.strokes.pop());
      this.redraw();
      this._syncHistoryButtons();
    },

    redo: function () {
      var bucket = this._getBucket(this.currentKey);
      if (bucket.redoStack.length === 0) return;
      bucket.strokes.push(bucket.redoStack.pop());
      this.redraw();
      this._syncHistoryButtons();
    },

    clear: function () {
      var bucket = this._getBucket(this.currentKey);
      if (bucket.strokes.length === 0) return;
      var last = bucket.strokes[bucket.strokes.length - 1];
      if (last && last.type === 'clear') return;
      bucket.strokes.push({ type: 'clear' });
      bucket.redoStack = [];
      this.redraw();
      this._syncHistoryButtons();
    },

    _bindCanvasEvents: function () {
      var self = this;

      this.canvas.addEventListener('pointerdown', function (e) {
        if (!self.isOpen) return;
        if (e.button !== 0 && e.pointerType === 'mouse') return;
        e.preventDefault();

        // Çizime başlanınca açık stil menüsünü otomatik kapat
        if (self.isPopoverOpen) {
          self.togglePopover(false);
        }

        self.isDrawing = true;
        self.activePointerId = e.pointerId;
        if (self.canvas.setPointerCapture) {
          try { self.canvas.setPointerCapture(e.pointerId); } catch (_) {}
        }

        var pt = self._getNormalizedPoint(e);
        self.activeStroke = {
          tool: self.tool,
          color: self._getActiveColor(),
          width: self._getActiveLineWidth(),
          points: [pt]
        };
        self.redraw();
      });

      this.canvas.addEventListener('pointermove', function (e) {
        if (!self.isDrawing || !self.activeStroke) return;
        if (self.activePointerId !== null && e.pointerId !== self.activePointerId) return;
        e.preventDefault();

        var pt = self._getNormalizedPoint(e);
        var pts = self.activeStroke.points;
        var prev = pts[pts.length - 1];
        var dx = (pt.x - prev.x) * self.canvas.clientWidth;
        var dy = (pt.y - prev.y) * self.canvas.clientHeight;
        if (dx * dx + dy * dy < 2.25) return;

        pts.push(pt);
        self.redraw();
      });

      function finishStroke(e) {
        if (!self.isDrawing) return;
        if (self.activePointerId !== null && e.pointerId !== undefined && e.pointerId !== self.activePointerId) return;

        self.isDrawing = false;
        self.activePointerId = null;

        if (self.activeStroke && self.activeStroke.points.length > 0) {
          var bucket = self._getBucket(self.currentKey);
          bucket.strokes.push(self.activeStroke);
          bucket.redoStack = [];
        }
        self.activeStroke = null;
        self.redraw();
        self._syncHistoryButtons();
      }

      this.canvas.addEventListener('pointerup', finishStroke);
      this.canvas.addEventListener('pointercancel', finishStroke);
    },

    _bindUIEvents: function () {
      var self = this;

      var fab = document.getElementById('sfDrawingFab');
      if (fab) {
        fab.addEventListener('click', function () {
          self.toggle();
        });
      }

      var closeBtn = document.getElementById('sfDrawingClose');
      if (closeBtn) {
        closeBtn.addEventListener('click', function () {
          self.toggle(false);
        });
      }

      // Tek birleştirilmiş Kalem/Stil tetikleyici:
      // Silgi modundaysa direkt kaleme döner; zaten kalem/fosforlu modundaysa üste ayar menüsünü açar/kapatır
      var styleBtn = document.getElementById('sfDrawingStyleBtn');
      if (styleBtn) {
        styleBtn.addEventListener('click', function (e) {
          e.stopPropagation();
          if (self.tool === 'eraser') {
            self.setTool(self.lastDrawTool);
          } else {
            self.togglePopover();
          }
        });
      }

      document.querySelectorAll('[data-sf-tool]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          self.setTool(btn.getAttribute('data-sf-tool'));
        });
      });

      document.querySelectorAll('[data-sf-color]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          self.setColor(btn.getAttribute('data-sf-color'));
        });
      });

      document.querySelectorAll('[data-sf-size]').forEach(function (btn) {
        btn.addEventListener('click', function () {
          self.setSize(btn.getAttribute('data-sf-size'));
        });
      });

      var undoBtn = document.getElementById('sfDrawingUndo');
      if (undoBtn) undoBtn.addEventListener('click', function () { self.undo(); });

      var redoBtn = document.getElementById('sfDrawingRedo');
      if (redoBtn) redoBtn.addEventListener('click', function () { self.redo(); });

      var clearBtn = document.getElementById('sfDrawingClear');
      if (clearBtn) clearBtn.addEventListener('click', function () { self.clear(); });

      // Dışarı tıklayınca popover'ı kapat
      document.addEventListener('click', function (e) {
        if (!self.isPopoverOpen) return;
        var dock = document.getElementById('sfDrawingDock');
        if (dock && !dock.contains(e.target)) {
          self.togglePopover(false);
        }
      });
    },

    _bindKeyboardEvents: function () {
      var self = this;
      document.addEventListener('keydown', function (e) {
        var tag = (e.target && e.target.tagName || '').toLowerCase();
        if (tag === 'input' || tag === 'textarea' || tag === 'select' || (e.target && e.target.isContentEditable)) return;

        if ((e.ctrlKey || e.metaKey) && !e.altKey) {
          var k = e.key.toLowerCase();
          if (k === 'z' && !e.shiftKey) {
            if (self.isOpen) {
              e.preventDefault();
              self.undo();
            }
            return;
          }
          if (k === 'y' || (k === 'z' && e.shiftKey)) {
            if (self.isOpen) {
              e.preventDefault();
              self.redo();
            }
            return;
          }
        }

        if (e.ctrlKey || e.metaKey || e.altKey) return;

        switch (e.key.toLowerCase()) {
          case 'd':
            if (!self.isOpen) self.toggle(true);
            self.setTool('pen');
            break;
          case 'h':
            if (!self.isOpen) self.toggle(true);
            self.setTool('highlighter');
            break;
          case 'e':
            if (self.isOpen) self.setTool('eraser');
            break;
          case 'escape':
            if (self.isPopoverOpen) {
              self.togglePopover(false);
            } else if (self.isOpen) {
              self.toggle(false);
            }
            break;
        }
      });
    },

    _syncUI: function () {
      var activeColor = this._getActiveColor();
      var isDrawActive = this.tool === 'pen' || this.tool === 'highlighter';
      var shownDrawTool = isDrawActive ? this.tool : this.lastDrawTool;

      // Stil tetikleyici butonunun ikonunu ve aktif renk noktasını güncelle
      var styleBtn = document.getElementById('sfDrawingStyleBtn');
      var styleIcon = document.getElementById('sfDrawingStyleIcon');
      var styleDot = document.getElementById('sfDrawingStyleDot');
      if (styleBtn) styleBtn.classList.toggle('active', isDrawActive);
      if (styleIcon) {
        styleIcon.className = shownDrawTool === 'highlighter' ? 'bi bi-highlighter' : 'bi bi-pencil-fill';
      }
      if (styleDot) {
        styleDot.style.backgroundColor = activeColor;
      }

      document.querySelectorAll('[data-sf-tool]').forEach(function (btn) {
        btn.classList.toggle('active', btn.getAttribute('data-sf-tool') === this.tool);
      }, this);

      document.querySelectorAll('[data-sf-color]').forEach(function (btn) {
        btn.classList.toggle('active', btn.getAttribute('data-sf-color') === activeColor);
      }, this);

      document.querySelectorAll('[data-sf-size]').forEach(function (btn) {
        btn.classList.toggle('active', btn.getAttribute('data-sf-size') === this.sizeKey);
      }, this);

      this._syncHistoryButtons();
    },

    _syncHistoryButtons: function () {
      var bucket = this._getBucket(this.currentKey);
      var undoBtn = document.getElementById('sfDrawingUndo');
      var redoBtn = document.getElementById('sfDrawingRedo');
      var clearBtn = document.getElementById('sfDrawingClear');

      var hasStrokes = bucket.strokes.length > 0;
      var lastIsClear = hasStrokes && bucket.strokes[bucket.strokes.length - 1].type === 'clear';

      if (undoBtn) undoBtn.disabled = !hasStrokes;
      if (redoBtn) redoBtn.disabled = bucket.redoStack.length === 0;
      if (clearBtn) clearBtn.disabled = !hasStrokes || lastIsClear;
    }
  };

  window.sfDrawingTool = SFDrawingTool;
})(window, document);
