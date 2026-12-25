(function (globalScope) {
    'use strict';

    function toNonNegativeInt(val) {
        var num = parseInt(val, 10);
        if (isNaN(num) || num < 0) return 0;
        return num;
    }

    function toFloat(val, fallback) {
        if (val === '' || val === null || val === undefined) return fallback;
        var normalized = String(val).replace(',', '.');
        var num = parseFloat(normalized);
        return isNaN(num) ? fallback : num;
    }

    function clamp(val, minVal, maxVal) {
        return Math.min(maxVal, Math.max(minVal, val));
    }

    function calculateNet(correct, wrong, wrongPenalty) {
        var d = toNonNegativeInt(correct);
        var y = toNonNegativeInt(wrong);
        var penalty = wrongPenalty || 4;
        return d - (y / penalty);
    }

    function calculateLgs(config, yearKey, inputs) {
        var years = (config && config.years) || {};
        var yearData = years[yearKey] || years[config.default_year] || {};
        var coeffs = yearData.coeffs || {};
        var base = typeof yearData.base === 'number' ? yearData.base : 194.75;
        var wrongPenalty = config.wrong_penalty || 3;
        var minScore = typeof config.min_score === 'number' ? config.min_score : 100.0;
        var maxScore = typeof config.max_score === 'number' ? config.max_score : 500.0;

        var totalCorrect = 0;
        var totalWrong = 0;
        var totalQuestionCount = 0;
        var totalNet = 0;
        var rawScore = base;
        var hasInput = false;
        var breakdown = [];

        (config.subjects || []).forEach(function (subj) {
            var entry = (inputs && inputs[subj.key]) || {};
            var correct = clamp(toNonNegativeInt(entry.d), 0, subj.max_q);
            var wrong = clamp(toNonNegativeInt(entry.y), 0, Math.max(0, subj.max_q - correct));
            if (correct > 0 || wrong > 0) hasInput = true;

            var net = calculateNet(correct, wrong, wrongPenalty);
            var coeff = typeof coeffs[subj.key] === 'number' ? coeffs[subj.key] : 0;

            totalCorrect += correct;
            totalWrong += wrong;
            totalQuestionCount += subj.max_q;
            totalNet += net;
            rawScore += net * coeff;

            breakdown.push({
                key: subj.key,
                label: subj.label,
                group: subj.group,
                max_q: subj.max_q,
                correct: correct,
                wrong: wrong,
                empty: Math.max(0, subj.max_q - correct - wrong),
                net: net,
                ratio: subj.max_q > 0 ? net / subj.max_q : 0
            });
        });

        var finalScore = clamp(rawScore, minScore, maxScore);

        return {
            year: yearKey,
            totalCorrect: totalCorrect,
            totalWrong: totalWrong,
            totalEmpty: Math.max(0, totalQuestionCount - totalCorrect - totalWrong),
            totalNet: totalNet,
            score: hasInput ? finalScore : null,
            rawPreviewScore: finalScore,
            breakdown: breakdown,
            hasInput: hasInput
        };
    }

    function calculateYks(config, yearKey, inputs, obpState) {
        var years = (config && config.years) || {};
        var yearData = years[yearKey] || years[config.default_year] || {};
        var wrongPenalty = config.wrong_penalty || 4;
        var minScore = typeof config.min_score === 'number' ? config.min_score : 100.0;
        var maxRawScore = typeof config.max_raw_score === 'number' ? config.max_raw_score : 500.0;

        var allSubjects = [];
        (config.tyt_subjects || []).forEach(function (s) {
            allSubjects.push({ key: s.key, label: s.label, max_q: s.max_q, section: 'tyt' });
        });
        (config.ayt_groups || []).forEach(function (g) {
            (g.subjects || []).forEach(function (s) {
                allSubjects.push({ key: s.key, label: s.label, max_q: s.max_q, section: g.id === 'ydt_group' ? 'ydt' : 'ayt' });
            });
        });

        var nets = {};
        var breakdown = [];
        var tytTotalNet = 0;
        var aytTotalNet = 0;
        var ydtTotalNet = 0;
        var hasTytInput = false;
        var hasAytInput = false;
        var hasYdtInput = false;

        allSubjects.forEach(function (subj) {
            var entry = (inputs && inputs[subj.key]) || {};
            var correct = clamp(toNonNegativeInt(entry.d), 0, subj.max_q);
            var wrong = clamp(toNonNegativeInt(entry.y), 0, Math.max(0, subj.max_q - correct));
            var net = calculateNet(correct, wrong, wrongPenalty);
            nets[subj.key] = net;

            if (correct > 0 || wrong > 0) {
                if (subj.section === 'tyt') hasTytInput = true;
                else if (subj.section === 'ayt') hasAytInput = true;
                else if (subj.section === 'ydt') hasYdtInput = true;
            }

            if (subj.section === 'tyt') tytTotalNet += net;
            else if (subj.section === 'ayt') aytTotalNet += net;
            else if (subj.section === 'ydt') ydtTotalNet += net;

            breakdown.push({
                key: subj.key,
                label: subj.label,
                section: subj.section,
                max_q: subj.max_q,
                correct: correct,
                wrong: wrong,
                empty: Math.max(0, subj.max_q - correct - wrong),
                net: net,
                ratio: subj.max_q > 0 ? net / subj.max_q : 0
            });
        });

        var state = obpState || {};
        var rawObp = toFloat(state.obp, NaN);
        var rawDiploma = toFloat(state.diploma, NaN);
        var obpValue = 0;
        if (!isNaN(rawObp)) {
            obpValue = clamp(rawObp, config.min_obp || 250, config.max_obp || 500);
        } else if (!isNaN(rawDiploma)) {
            var dClamped = clamp(rawDiploma, config.min_diploma || 50, config.max_diploma || 100);
            obpValue = dClamped * 5;
        }

        var brokenObp = Boolean(state.brokenObp);
        var obpMultiplier = brokenObp ? (config.broken_obp_multiplier || 0.06) : (config.obp_multiplier || 0.12);
        var obpBonus = obpValue > 0 ? obpValue * obpMultiplier : 0;

        var tytEligible = (nets.tyt_turkce >= 0.5 || nets.tyt_mat >= 0.5);
        var aytFenNet = (nets.ayt_fizik || 0) + (nets.ayt_kimya || 0) + (nets.ayt_biyoloji || 0);
        var aytEdbSos1Net = (nets.ayt_edebiyat || 0) + (nets.ayt_tarih1 || 0) + (nets.ayt_cografya1 || 0);
        var aytSos2Net = (nets.ayt_tarih2 || 0) + (nets.ayt_cografya2 || 0) + (nets.ayt_felsefe || 0) + (nets.ayt_din || 0);

        var rules = {
            tyt: {
                eligible: tytEligible,
                hasSectionInput: hasTytInput,
                reason: tytEligible ? '' : 'TYT için Türkçe veya Matematikten en az 0,5 net gerekir.'
            },
            say: {
                eligible: tytEligible && ((nets.ayt_mat || 0) >= 0.5 || aytFenNet >= 0.5),
                hasSectionInput: hasTytInput || hasAytInput,
                reason: !tytEligible
                    ? 'Önce TYT’de Türkçe veya Matematikten en az 0,5 net gerekir.'
                    : 'SAY puanı için AYT Matematik veya Fen’den en az 0,5 net gerekir.'
            },
            ea: {
                eligible: tytEligible && ((nets.ayt_mat || 0) >= 0.5 || aytEdbSos1Net >= 0.5),
                hasSectionInput: hasTytInput || hasAytInput,
                reason: !tytEligible
                    ? 'Önce TYT’de Türkçe veya Matematikten en az 0,5 net gerekir.'
                    : 'EA puanı için AYT Matematik veya Edb-Sos1’den en az 0,5 net gerekir.'
            },
            soz: {
                eligible: tytEligible && (aytEdbSos1Net >= 0.5 || aytSos2Net >= 0.5),
                hasSectionInput: hasTytInput || hasAytInput,
                reason: !tytEligible
                    ? 'Önce TYT’de Türkçe veya Matematikten en az 0,5 net gerekir.'
                    : 'SÖZ puanı için AYT Edb-Sos1 veya Sos2’den en az 0,5 net gerekir.'
            },
            dil: {
                eligible: tytEligible && ((nets.ydt || 0) >= 0.5),
                hasSectionInput: hasYdtInput,
                reason: !tytEligible
                    ? 'Önce TYT’de Türkçe veya Matematikten en az 0,5 net gerekir.'
                    : 'DİL puanı için YDT’den en az 0,5 net gerekir.'
            }
        };

        var scores = {};
        ['tyt', 'say', 'ea', 'soz', 'dil'].forEach(function (scoreType) {
            var typeData = yearData[scoreType] || {};
            var base = typeof typeData.base === 'number' ? typeData.base : minScore;
            var coeffs = typeData.coeffs || {};
            var rule = rules[scoreType];

            if (!rule.eligible) {
                scores[scoreType] = {
                    raw: null,
                    placement: null,
                    eligible: false,
                    hasSectionInput: rule.hasSectionInput,
                    reason: rule.reason
                };
                return;
            }

            var sum = base;
            Object.keys(coeffs).forEach(function (subjKey) {
                sum += (nets[subjKey] || 0) * coeffs[subjKey];
            });

            var raw = clamp(sum, minScore, maxRawScore);
            var placement = raw + obpBonus;

            scores[scoreType] = {
                raw: raw,
                placement: placement,
                eligible: true,
                hasSectionInput: rule.hasSectionInput,
                reason: ''
            };
        });

        return {
            year: yearKey,
            nets: nets,
            tytTotalNet: tytTotalNet,
            aytTotalNet: aytTotalNet,
            ydtTotalNet: ydtTotalNet,
            obpValue: obpValue,
            obpBonus: obpBonus,
            brokenObp: brokenObp,
            scores: scores,
            breakdown: breakdown,
            hasInput: hasTytInput || hasAytInput || hasYdtInput
        };
    }

    function getWeakSubjectRecommendations(breakdown, courseLinks, maxItems) {
        var limit = typeof maxItems === 'number' ? maxItems : 2;
        var links = courseLinks || {};
        return (breakdown || [])
            .filter(function (item) {
                return (item.correct + item.wrong) > 0 && item.ratio < 0.75;
            })
            .sort(function (a, b) {
                return a.ratio - b.ratio;
            })
            .slice(0, limit)
            .map(function (item) {
                var linkObj = links[item.key] || {};
                return {
                    key: item.key,
                    label: item.label,
                    net: item.net,
                    max_q: item.max_q,
                    courseLabel: linkObj.label || item.label,
                    url: linkObj.url || '/yeni-eklenenler'
                };
            });
    }

    function formatScore(val) {
        if (val === null || val === undefined || isNaN(val)) return '—';
        return Number(val).toLocaleString('tr-TR', {
            minimumFractionDigits: 3,
            maximumFractionDigits: 3
        });
    }

    function formatNet(val) {
        if (val === null || val === undefined || isNaN(val)) return '0,00';
        return Number(val).toLocaleString('tr-TR', {
            minimumFractionDigits: 2,
            maximumFractionDigits: 2
        });
    }

    function initExamCalculator() {
        var root = document.getElementById('sdExamCalcRoot');
        var configEl = document.getElementById('sdCalcConfig');
        if (!root || !configEl) return;

        var config = JSON.parse(configEl.textContent || '{}');
        var linksEl = document.getElementById('sdCourseLinks');
        var courseLinks = linksEl ? JSON.parse(linksEl.textContent || '{}') : {};
        var examType = root.getAttribute('data-exam-type') || 'lgs';

        var yearSelect = document.getElementById('sdExamYear');
        var resetBtn = document.getElementById('sdCalcResetBtn');
        var lastTrackedSignature = '';
        var trackTimer = null;

        function collectInputs() {
            var inputs = {};
            var rows = root.querySelectorAll('[data-subject-row]');
            rows.forEach(function (row) {
                var key = row.getAttribute('data-subject-row');
                var dInput = row.querySelector('[data-field="d"]');
                var yInput = row.querySelector('[data-field="y"]');
                inputs[key] = {
                    d: dInput ? dInput.value : '',
                    y: yInput ? yInput.value : ''
                };
            });
            return inputs;
        }

        function enforceRowBounds(targetInput) {
            var row = targetInput.closest('[data-subject-row]');
            if (!row) return;
            var maxQ = toNonNegativeInt(row.getAttribute('data-max-q'));
            var dInput = row.querySelector('[data-field="d"]');
            var yInput = row.querySelector('[data-field="y"]');
            var field = targetInput.getAttribute('data-field');

            var rawVal = targetInput.value;
            if (rawVal === '') {
                clearRowWarning(row);
                return;
            }

            var val = toNonNegativeInt(rawVal);
            if (String(val) !== rawVal && rawVal !== '') {
                targetInput.value = val === 0 && rawVal.indexOf('-') !== -1 ? 0 : val;
            }

            var dVal = toNonNegativeInt(dInput ? dInput.value : 0);
            var yVal = toNonNegativeInt(yInput ? yInput.value : 0);

            if (dVal + yVal > maxQ) {
                var otherVal = field === 'd' ? yVal : dVal;
                var clamped = Math.max(0, maxQ - otherVal);
                targetInput.value = clamped;
                showRowWarning(row, 'Doğru + Yanlış toplamı ' + maxQ + ' soruyu geçemez.');
            } else {
                clearRowWarning(row);
            }
        }

        function showRowWarning(row, msg) {
            row.classList.add('sd-row-invalid');
            var warnEl = row.querySelector('[data-row-warning]');
            if (warnEl) {
                warnEl.textContent = msg;
                warnEl.classList.remove('d-none');
            }
        }

        function clearRowWarning(row) {
            row.classList.remove('sd-row-invalid');
            var warnEl = row.querySelector('[data-row-warning]');
            if (warnEl) {
                warnEl.textContent = '';
                warnEl.classList.add('d-none');
            }
        }

        function renderRecommendations(breakdown) {
            var box = document.getElementById('sdCalcRecommendations');
            var list = document.getElementById('sdCalcRecList');
            if (!box || !list) return;

            var recs = getWeakSubjectRecommendations(breakdown, courseLinks, 2);
            if (!recs.length) {
                box.classList.add('d-none');
                list.innerHTML = '';
                return;
            }

            var html = '';
            recs.forEach(function (rec) {
                var safeLabel = document.createElement('span');
                safeLabel.textContent = rec.label;
                var safeCourse = document.createElement('span');
                safeCourse.textContent = rec.courseLabel;

                html += '<a href="' + encodeURI(rec.url) + '" class="sd-rec-item text-decoration-none">' +
                    '<div class="d-flex justify-content-between align-items-center gap-2">' +
                        '<div>' +
                            '<div class="fw-semibold sd-rec-title">' + safeLabel.innerHTML + ' (' + formatNet(rec.net) + ' / ' + rec.max_q + ' net)</div>' +
                            '<div class="sd-rec-sub">' + safeCourse.innerHTML + ' konu anlatımlarına göz at</div>' +
                        '</div>' +
                        '<i class="bi bi-arrow-right-short fs-5 flex-shrink-0" aria-hidden="true"></i>' +
                    '</div>' +
                '</a>';
            });
            list.innerHTML = html;
            box.classList.remove('d-none');
        }

        function scheduleGaEvent(yearKey, hasInput) {
            if (!hasInput || typeof window.sfTrackEvent !== 'function') return;
            var signature = examType + ':' + yearKey;
            if (signature === lastTrackedSignature) return;
            if (trackTimer) clearTimeout(trackTimer);
            trackTimer = setTimeout(function () {
                if (signature !== lastTrackedSignature) {
                    lastTrackedSignature = signature;
                    window.sfTrackEvent('puan_hesaplandi', {
                        exam_type: examType,
                        year: yearKey
                    });
                }
            }, 1500);
        }

        function updateLgsUI() {
            var yearKey = yearSelect ? yearSelect.value : config.default_year;
            var inputs = collectInputs();
            var res = calculateLgs(config, yearKey, inputs);

            res.breakdown.forEach(function (item) {
                var row = root.querySelector('[data-subject-row="' + item.key + '"]');
                if (!row) return;
                var netEl = row.querySelector('[data-net-badge]');
                if (netEl) netEl.textContent = formatNet(item.net) + ' Net';
            });

            var scoreEl = document.getElementById('sdLgsScoreMain');
            var mobileScoreEl = document.getElementById('sdLgsScoreMobile');
            var netEl = document.getElementById('sdLgsTotalNet');
            var mobileNetEl = document.getElementById('sdLgsNetMobile');
            var dEl = document.getElementById('sdLgsTotalCorrect');
            var yEl = document.getElementById('sdLgsTotalWrong');
            var bEl = document.getElementById('sdLgsTotalEmpty');

            var formattedScore = res.hasInput ? formatScore(res.score) : '—';
            if (scoreEl) scoreEl.textContent = formattedScore;
            if (mobileScoreEl) mobileScoreEl.textContent = formattedScore;
            if (netEl) netEl.textContent = formatNet(res.totalNet);
            if (mobileNetEl) mobileNetEl.textContent = formatNet(res.totalNet) + ' Net';
            if (dEl) dEl.textContent = res.totalCorrect;
            if (yEl) yEl.textContent = res.totalWrong;
            if (bEl) bEl.textContent = res.totalEmpty;

            renderRecommendations(res.breakdown);
            scheduleGaEvent(yearKey, res.hasInput);
        }

        function updateYksUI() {
            var yearKey = yearSelect ? yearSelect.value : config.default_year;
            var diplomaInput = document.getElementById('sdDiplomaInput');
            var obpInput = document.getElementById('sdObpInput');
            var brokenCheckbox = document.getElementById('sdBrokenObp');

            var inputs = collectInputs();
            var res = calculateYks(config, yearKey, inputs, {
                diploma: diplomaInput ? diplomaInput.value : '',
                obp: obpInput ? obpInput.value : '',
                brokenObp: brokenCheckbox ? brokenCheckbox.checked : false
            });

            res.breakdown.forEach(function (item) {
                var row = root.querySelector('[data-subject-row="' + item.key + '"]');
                if (!row) return;
                var netEl = row.querySelector('[data-net-badge]');
                if (netEl) netEl.textContent = formatNet(item.net) + ' Net';
            });

            var tytNetEl = document.getElementById('sdYksTytNet');
            var aytNetEl = document.getElementById('sdYksAytNet');
            var obpBonusEl = document.getElementById('sdYksObpBonus');
            if (tytNetEl) tytNetEl.textContent = formatNet(res.tytTotalNet);
            if (aytNetEl) aytNetEl.textContent = formatNet(res.aytTotalNet);
            if (obpBonusEl) obpBonusEl.textContent = '+' + formatScore(res.obpBonus);

            var mobileTytEl = document.getElementById('sdYksMobileTyt');
            var mobileSayEl = document.getElementById('sdYksMobileSay');
            var mobileEaEl = document.getElementById('sdYksMobileEa');
            if (mobileTytEl) mobileTytEl.textContent = formatScore(res.scores.tyt.placement);
            if (mobileSayEl) mobileSayEl.textContent = formatScore(res.scores.say.placement);
            if (mobileEaEl) mobileEaEl.textContent = formatScore(res.scores.ea.placement);

            ['tyt', 'say', 'ea', 'soz', 'dil'].forEach(function (typeKey) {
                var card = document.getElementById('sdScoreCard_' + typeKey);
                if (!card) return;
                var data = res.scores[typeKey];
                var rawEl = card.querySelector('[data-raw-score]');
                var plcEl = card.querySelector('[data-placement-score]');
                var hintEl = card.querySelector('[data-eligibility-hint]');

                if (rawEl) rawEl.textContent = formatScore(data.raw);
                if (plcEl) plcEl.textContent = formatScore(data.placement);
                if (hintEl) {
                    if (!data.eligible && data.hasSectionInput) {
                        hintEl.textContent = data.reason;
                        hintEl.classList.remove('d-none');
                    } else {
                        hintEl.textContent = '';
                        hintEl.classList.add('d-none');
                    }
                }
            });

            renderRecommendations(res.breakdown);
            scheduleGaEvent(yearKey, res.hasInput);
        }

        function updateUI() {
            if (examType === 'lgs') updateLgsUI();
            else updateYksUI();
        }

        var diplomaInput = document.getElementById('sdDiplomaInput');
        var obpInput = document.getElementById('sdObpInput');
        var brokenCheckbox = document.getElementById('sdBrokenObp');

        if (diplomaInput && obpInput) {
            diplomaInput.addEventListener('input', function () {
                var val = toFloat(diplomaInput.value, NaN);
                if (isNaN(val)) {
                    obpInput.value = '';
                } else {
                    var clamped = clamp(val, 0, 100);
                    obpInput.value = (clamped * 5).toFixed(1).replace(/\.0$/, '');
                }
                updateUI();
            });

            obpInput.addEventListener('input', function () {
                var val = toFloat(obpInput.value, NaN);
                if (isNaN(val)) {
                    diplomaInput.value = '';
                } else {
                    var clamped = clamp(val, 0, 500);
                    diplomaInput.value = (clamped / 5).toFixed(2).replace(/\.00$/, '').replace(/(\.\d)0$/, '$1');
                }
                updateUI();
            });
        }

        if (brokenCheckbox) {
            brokenCheckbox.addEventListener('change', updateUI);
        }

        root.querySelectorAll('[data-subject-row] input').forEach(function (inp) {
            inp.addEventListener('input', function () {
                enforceRowBounds(inp);
                updateUI();
            });
        });

        if (yearSelect) {
            yearSelect.addEventListener('change', updateUI);
        }

        if (resetBtn) {
            resetBtn.addEventListener('click', function () {
                root.querySelectorAll('[data-subject-row]').forEach(function (row) {
                    clearRowWarning(row);
                    row.querySelectorAll('input').forEach(function (inp) {
                        inp.value = '';
                    });
                });
                if (diplomaInput) diplomaInput.value = '';
                if (obpInput) obpInput.value = '';
                if (brokenCheckbox) brokenCheckbox.checked = false;
                updateUI();
            });
        }

        updateUI();
    }

    var api = {
        calculateNet: calculateNet,
        calculateLgs: calculateLgs,
        calculateYks: calculateYks,
        getWeakSubjectRecommendations: getWeakSubjectRecommendations
    };

    if (typeof module !== 'undefined' && module.exports) {
        module.exports = api;
    } else {
        globalScope.SFExamCalculator = api;
        document.addEventListener('DOMContentLoaded', initExamCalculator);
    }
})(typeof window !== 'undefined' ? window : globalThis);
