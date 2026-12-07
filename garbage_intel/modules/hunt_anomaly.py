"""Detecção de anomalias em séries temporais para threat hunting (grupo G, lote G02).

Análise puramente offline sobre séries de contagens e carimbos de tempo já
coletados pelo operador: picos e quedas de volume, quebra de periodicidade,
desvios sazonais, beaconing (inclusive com jitter e via DNS) e outliers.

Só biblioteca padrão. Nenhuma função faz requisição de rede e nenhuma lida
com dados pessoais: as entradas são contagens agregadas e carimbos de tempo.
"""

from __future__ import annotations

import math
import statistics
from collections.abc import Iterable, Mapping, Sequence
from typing import Any

from ..errors import ValidationError

__all__ = [
    "detect_volume_spike",
    "detect_volume_drop",
    "detect_periodicity_break",
    "detect_seasonal_deviation",
    "forecast_expected_volume",
    "compute_rolling_zscore",
    "compute_rolling_median_baseline",
    "detect_slow_and_low_activity",
    "detect_beaconing_intervals",
    "score_beacon_regularity",
    "detect_jittered_beaconing",
    "detect_dns_beaconing",
    "detect_heartbeat_anomalies",
    "detect_rare_value_surge",
    "detect_new_value_appearance",
    "detect_value_disappearance",
    "compare_day_over_day_series",
    "compare_week_over_week_series",
    "detect_weekend_anomaly",
    "detect_holiday_baseline_shift",
    "smooth_series_noise",
    "detrend_series_values",
    "compute_series_volatility",
    "flag_series_outliers",
]

_MAX_ITEMS = 10_000


# ---------------------------------------------------------------------------
# Validação e estatística básica
# ---------------------------------------------------------------------------

def _series(values: Any, name: str = "series") -> list[float]:
    """Valida uma série numérica e a devolve como lista de floats."""
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValidationError(f"{name} must be a sequence of numbers")
    out: list[float] = []
    for item in values:
        if isinstance(item, bool) or not isinstance(item, (int, float)):
            raise ValidationError(f"{name} must contain only numbers")
        if isinstance(item, float) and (math.isnan(item) or math.isinf(item)):
            raise ValidationError(f"{name} must not contain NaN or infinite values")
        out.append(float(item))
    if not out:
        raise ValidationError(f"{name} must not be empty")
    if len(out) > _MAX_ITEMS:
        raise ValidationError(f"{name} exceeds the {_MAX_ITEMS} item limit")
    return out


def _timestamps(values: Any, name: str = "timestamps") -> list[float]:
    """Valida carimbos de tempo (época em segundos) em ordem crescente."""
    series = _series(values, name)
    for prev, cur in zip(series, series[1:]):
        if cur < prev:
            raise ValidationError(f"{name} must be sorted in ascending order")
    return series


def _mean(values: Sequence[float]) -> float:
    return sum(values) / len(values)


def _std(values: Sequence[float]) -> float:
    if len(values) < 2:
        return 0.0
    return statistics.pstdev(values)


def _relative_deviation(actual: float, expected: float) -> float:
    """Desvio relativo; usa o módulo do esperado como referência."""
    if expected == 0:
        return math.inf if actual != 0 else 0.0
    return (actual - expected) / abs(expected)


def _zscore(value: float, mean: float, std: float) -> float:
    if std == 0:
        return math.inf if value > mean else (-math.inf if value < mean else 0.0)
    return (value - mean) / std


# ---------------------------------------------------------------------------
# Volume: picos, quedas e previsão
# ---------------------------------------------------------------------------

def detect_volume_spike(
    series: Any,
    *,
    threshold_z: float = 3.0,
    min_baseline: int = 5,
) -> list[dict[str, Any]]:
    """Detecta picos súbitos de volume acima do esperado.

    A linha de base de cada ponto é a média e o desvio padrão dos pontos
    anteriores (janela expansiva); um ponto é pico quando seu z-score em
    relação a essa base atinge ``threshold_z`` e o valor supera a média.
    """
    values = _series(series)
    if threshold_z <= 0:
        raise ValidationError("threshold_z must be positive")
    if min_baseline < 2:
        raise ValidationError("min_baseline must be at least 2")
    spikes: list[dict[str, Any]] = []
    for index, value in enumerate(values):
        baseline = values[:index]
        if len(baseline) < min_baseline:
            continue
        mean = _mean(baseline)
        std = _std(baseline)
        z = _zscore(value, mean, std)
        if value > mean and z >= threshold_z:
            spikes.append({
                "index": index,
                "value": value,
                "baseline_mean": mean,
                "baseline_std": std,
                "z_score": z,
                "severity": "alta" if z >= threshold_z * 2 else "media",
            })
    return spikes


def detect_volume_drop(
    series: Any,
    *,
    threshold_z: float = 3.0,
    min_baseline: int = 5,
    drop_ratio: float = 0.5,
) -> list[dict[str, Any]]:
    """Detecta quedas súbitas de volume que podem indicar perda de telemetria.

    Um ponto é queda quando cai ``threshold_z`` desvios abaixo da média dos
    pontos anteriores e fica em no máximo ``drop_ratio`` da média.
    """
    values = _series(series)
    if threshold_z <= 0:
        raise ValidationError("threshold_z must be positive")
    if min_baseline < 2:
        raise ValidationError("min_baseline must be at least 2")
    if not 0 < drop_ratio < 1:
        raise ValidationError("drop_ratio must be between 0 and 1")
    drops: list[dict[str, Any]] = []
    for index, value in enumerate(values):
        baseline = values[:index]
        if len(baseline) < min_baseline:
            continue
        mean = _mean(baseline)
        std = _std(baseline)
        z = _zscore(value, mean, std)
        if mean > 0 and value <= mean * drop_ratio and z <= -threshold_z:
            drops.append({
                "index": index,
                "value": value,
                "baseline_mean": mean,
                "baseline_std": std,
                "z_score": z,
                "drop_ratio": value / mean,
                "severity": "alta" if value <= mean * drop_ratio / 2 else "media",
            })
    return drops


def detect_periodicity_break(
    series: Any,
    *,
    period: int,
    tolerance: float = 0.25,
) -> list[dict[str, Any]]:
    """Detecta quebra de periodicidade numa série antes regular.

    Cada ponto a partir de ``period`` é comparado com o ponto exatamente um
    período antes; desvios relativos acima de ``tolerance`` são sinalizados.
    """
    values = _series(series)
    if period < 1:
        raise ValidationError("period must be at least 1")
    if len(values) <= period:
        raise ValidationError("series must be longer than period")
    if tolerance < 0:
        raise ValidationError("tolerance must not be negative")
    breaks: list[dict[str, Any]] = []
    for index in range(period, len(values)):
        expected = values[index - period]
        actual = values[index]
        deviation = _relative_deviation(actual, expected)
        if abs(deviation) > tolerance:
            breaks.append({
                "index": index,
                "expected": expected,
                "actual": actual,
                "deviation": deviation,
            })
    return breaks


def detect_seasonal_deviation(
    series: Any,
    *,
    season_length: int,
    tolerance: float = 0.25,
) -> list[dict[str, Any]]:
    """Detecta desvio do padrão sazonal esperado da série.

    O valor esperado de cada posição é a média dos valores da mesma posição
    nos ciclos anteriores; desvios relativos acima de ``tolerance`` viram
    alerta. Precisa de ao menos dois ciclos completos.
    """
    values = _series(series)
    if season_length < 2:
        raise ValidationError("season_length must be at least 2")
    if len(values) < 2 * season_length:
        raise ValidationError("series needs at least two full seasons")
    if tolerance < 0:
        raise ValidationError("tolerance must not be negative")
    deviations: list[dict[str, Any]] = []
    for index in range(season_length, len(values)):
        position = index % season_length
        previous = [
            values[i] for i in range(position, index, season_length)
        ]
        expected = _mean(previous)
        actual = values[index]
        deviation = _relative_deviation(actual, expected)
        if abs(deviation) > tolerance:
            deviations.append({
                "index": index,
                "season_position": position,
                "expected": expected,
                "actual": actual,
                "deviation": deviation,
            })
    return deviations


def forecast_expected_volume(
    series: Any,
    *,
    periods: int = 1,
    window: int | None = None,
) -> list[float]:
    """Projeta o volume esperado para as próximas janelas a partir do histórico.

    Ajusta uma reta (mínimos quadrados) sobre as últimas ``window`` janelas
    (padrão: toda a série) e extrapola ``periods`` pontos. Valores negativos
    são limitados a zero, pois volume não pode ser negativo.
    """
    values = _series(series)
    if periods < 1:
        raise ValidationError("periods must be at least 1")
    if window is not None and window < 2:
        raise ValidationError("window must be at least 2")
    history = values[-window:] if window else values
    if len(history) < 2:
        raise ValidationError("series needs at least 2 points to forecast")
    n = len(history)
    xs = list(range(n))
    mean_x = _mean([float(x) for x in xs])
    mean_y = _mean(history)
    denom = sum((x - mean_x) ** 2 for x in xs)
    slope = sum((x - mean_x) * (y - mean_y) for x, y in zip(xs, history)) / denom
    intercept = mean_y - slope * mean_x
    return [max(0.0, intercept + slope * (n + step)) for step in range(periods)]


def compute_rolling_zscore(
    series: Any,
    *,
    window: int = 5,
) -> list[float | None]:
    """Calcula o z-score móvel para pontuar desvios ponto a ponto.

    Cada ponto é comparado com a média e o desvio padrão dos ``window``
    pontos anteriores. Os primeiros ``window`` pontos não têm base completa
    e recebem ``None``.
    """
    values = _series(series)
    if window < 2:
        raise ValidationError("window must be at least 2")
    scores: list[float | None] = []
    for index, value in enumerate(values):
        if index < window:
            scores.append(None)
            continue
        baseline = values[index - window:index]
        scores.append(_zscore(value, _mean(baseline), _std(baseline)))
    return scores


def compute_rolling_median_baseline(
    series: Any,
    *,
    window: int = 5,
) -> list[float]:
    """Calcula a mediana móvel como linha de base robusta a picos.

    A mediana da janela deslizante (incluindo o ponto atual) não é puxada
    por picos isolados, ao contrário da média.
    """
    values = _series(series)
    if window < 1:
        raise ValidationError("window must be at least 1")
    return [
        float(statistics.median(values[max(0, index - window + 1):index + 1]))
        for index in range(len(values))
    ]


def detect_slow_and_low_activity(
    series: Any,
    *,
    threshold: float,
    min_count: int = 3,
) -> list[dict[str, Any]]:
    """Detecta atividade lenta e persistente abaixo dos limiares usuais.

    Procura sequências de ao menos ``min_count`` janelas consecutivas com
    contagem maior que zero e até ``threshold``: o padrão "low-and-slow"
    que escapa de alertas de volume.
    """
    values = _series(series)
    if threshold < 0:
        raise ValidationError("threshold must not be negative")
    if min_count < 1:
        raise ValidationError("min_count must be at least 1")
    runs: list[dict[str, Any]] = []
    start: int | None = None
    for index, value in enumerate(values):
        active = 0 < value <= threshold
        if active and start is None:
            start = index
        elif not active and start is not None:
            if index - start >= min_count:
                window_values = values[start:index]
                runs.append({
                    "start_index": start,
                    "end_index": index - 1,
                    "length": index - start,
                    "total": sum(window_values),
                    "max_count": max(window_values),
                })
            start = None
    if start is not None and len(values) - start >= min_count:
        window_values = values[start:]
        runs.append({
            "start_index": start,
            "end_index": len(values) - 1,
            "length": len(values) - start,
            "total": sum(window_values),
            "max_count": max(window_values),
        })
    return runs


# ---------------------------------------------------------------------------
# Beaconing
# ---------------------------------------------------------------------------

def _intervals(timestamps: Sequence[float]) -> list[float]:
    return [b - a for a, b in zip(timestamps, timestamps[1:])]


def _beacon_runs(
    intervals: list[float],
    *,
    jitter: float,
    min_count: int,
) -> list[dict[str, Any]]:
    """Agrupa intervalos consecutivos cuja variação relativa à mediana da corrida fica dentro de ``jitter``."""
    runs: list[dict[str, Any]] = []
    start = 0
    for index in range(1, len(intervals) + 1):
        window = intervals[start:index]
        median = statistics.median(window)
        broken = False
        if index < len(intervals):
            candidate = intervals[index]
            deviation = abs(candidate - median) / median if median else math.inf
            if deviation > jitter:
                broken = True
        if broken or index == len(intervals):
            if len(window) + 1 >= min_count:
                runs.append({
                    "start_index": start,
                    "end_index": index,
                    "count": len(window) + 1,
                    "median_interval": median,
                    "jitter": max(
                        abs(iv - median) / median if median else 0.0
                        for iv in window
                    ),
                })
            start = index
    return runs


def detect_beaconing_intervals(
    timestamps: Any,
    *,
    tolerance: float = 0.1,
    min_count: int = 5,
) -> list[dict[str, Any]]:
    """Detecta intervalos regulares de comunicação típicos de beaconing.

    Procura corridas de ao menos ``min_count`` eventos cujos intervalos
    variam no máximo ``tolerance`` (fração) em torno da mediana da corrida.
    """
    stamps = _timestamps(timestamps)
    if not 0 <= tolerance < 1:
        raise ValidationError("tolerance must be between 0 and 1")
    if min_count < 3:
        raise ValidationError("min_count must be at least 3")
    if len(stamps) < min_count:
        return []
    return _beacon_runs(_intervals(stamps), jitter=tolerance, min_count=min_count)


def score_beacon_regularity(timestamps: Any) -> dict[str, Any]:
    """Pontua a regularidade dos intervalos de comunicação de um destino.

    O escore vai de 0 (intervalos caóticos) a 1 (intervalos perfeitamente
    regulares) e deriva do coeficiente de variação dos intervalos.
    """
    stamps = _timestamps(timestamps)
    if len(stamps) < 2:
        raise ValidationError("at least 2 timestamps are needed")
    intervals = _intervals(stamps)
    mean = _mean(intervals)
    std = _std(intervals)
    cv = std / mean if mean else 0.0
    return {
        "count": len(stamps),
        "interval_count": len(intervals),
        "median_interval": float(statistics.median(intervals)),
        "mean_interval": mean,
        "std_interval": std,
        "coefficient_of_variation": cv,
        "score": max(0.0, 1.0 - cv),
    }


def detect_jittered_beaconing(
    timestamps: Any,
    *,
    jitter: float = 0.3,
    min_count: int = 5,
) -> list[dict[str, Any]]:
    """Detecta beaconing com jitter intencional para escapar de limiar fixo.

    Como :func:`detect_beaconing_intervals`, mas aceita variação relativa de
    até ``jitter`` em torno da mediana — o padrão de um beacon que embaralha
    os intervalos de propósito sem perder a cadência média.
    """
    stamps = _timestamps(timestamps)
    if not 0 < jitter < 1:
        raise ValidationError("jitter must be between 0 and 1")
    if min_count < 3:
        raise ValidationError("min_count must be at least 3")
    if len(stamps) < min_count:
        return []
    runs = _beacon_runs(_intervals(stamps), jitter=jitter, min_count=min_count)
    for run in runs:
        run["jittered"] = True
    return runs


def detect_dns_beaconing(
    queries: Any,
    *,
    tolerance: float = 0.15,
    min_count: int = 5,
) -> list[dict[str, Any]]:
    """Detecta beaconing via consultas DNS periódicas a um domínio.

    Agrupa as consultas por domínio e aplica a análise de regularidade de
    intervalos em cada grupo com ao menos ``min_count`` consultas.
    ``queries`` é uma lista de mapeamentos com ``domain`` e ``timestamp``.
    """
    if isinstance(queries, (str, bytes)) or not isinstance(queries, Iterable):
        raise ValidationError("queries must be a sequence of mappings")
    by_domain: dict[str, list[float]] = {}
    for query in queries:
        if not isinstance(query, Mapping):
            raise ValidationError("each query must be a mapping")
        domain = query.get("domain")
        stamp = query.get("timestamp")
        if not isinstance(domain, str) or not domain:
            raise ValidationError("each query needs a non-empty domain")
        if isinstance(stamp, bool) or not isinstance(stamp, (int, float)):
            raise ValidationError("each query needs a numeric timestamp")
        by_domain.setdefault(domain, []).append(float(stamp))
    findings: list[dict[str, Any]] = []
    for domain in sorted(by_domain):
        stamps = sorted(by_domain[domain])
        if len(stamps) < min_count:
            continue
        regularity = score_beacon_regularity(stamps)
        runs = detect_beaconing_intervals(stamps, tolerance=tolerance, min_count=min_count)
        findings.append({
            "domain": domain,
            "count": len(stamps),
            "median_interval": regularity["median_interval"],
            "regularity_score": regularity["score"],
            "beacon": bool(runs) or regularity["score"] >= 0.9,
            "runs": runs,
        })
    return findings


def detect_heartbeat_anomalies(
    heartbeats: Any,
    *,
    expected_interval: float,
    tolerance: float = 0.25,
) -> list[dict[str, Any]]:
    """Detecta anomalias em sinais de heartbeat de agentes e sensores.

    Compara cada intervalo entre batimentos com o ``expected_interval``:
    intervalos longos demais indicam batimentos perdidos; intervalos
    curtos demais indicam batimento duplicado ou adiantado.
    """
    stamps = _timestamps(heartbeats)
    if expected_interval <= 0:
        raise ValidationError("expected_interval must be positive")
    if not 0 <= tolerance < 1:
        raise ValidationError("tolerance must be between 0 and 1")
    anomalies: list[dict[str, Any]] = []
    for index, gap in enumerate(_intervals(stamps), start=1):
        if gap > expected_interval * (1 + tolerance):
            missed = max(0, round(gap / expected_interval) - 1)
            anomalies.append({
                "index": index,
                "type": "missing",
                "gap": gap,
                "expected_interval": expected_interval,
                "missed_count": missed,
            })
        elif gap < expected_interval * (1 - tolerance):
            anomalies.append({
                "index": index,
                "type": "early",
                "gap": gap,
                "expected_interval": expected_interval,
                "missed_count": 0,
            })
    return anomalies


# ---------------------------------------------------------------------------
# Valores: raridade, aparecimento e desaparecimento
# ---------------------------------------------------------------------------

def detect_rare_value_surge(
    values: Any,
    baseline_counts: Any,
    *,
    threshold_ratio: float = 3.0,
    min_count: int = 3,
) -> list[dict[str, Any]]:
    """Detecta aumento súbito de um valor antes raro na série.

    Compara a contagem de cada valor na janela atual com sua contagem na
    linha de base (``baseline_counts``). Valores sem histórico de base são
    tratados como surto se atingirem ``min_count``.
    """
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValidationError("values must be a sequence")
    if not isinstance(baseline_counts, Mapping):
        raise ValidationError("baseline_counts must be a mapping")
    if threshold_ratio <= 0:
        raise ValidationError("threshold_ratio must be positive")
    if min_count < 1:
        raise ValidationError("min_count must be at least 1")
    for base in baseline_counts.values():
        if isinstance(base, bool) or not isinstance(base, (int, float)) or base < 0:
            raise ValidationError("baseline_counts must map to non-negative numbers")
    current: dict[Any, int] = {}
    for value in values:
        try:
            hash(value)
        except TypeError as exc:
            raise ValidationError("values must be hashable") from exc
        current[value] = current.get(value, 0) + 1
    surges: list[dict[str, Any]] = []
    for value in sorted(current, key=repr):
        count = current[value]
        if count < min_count:
            continue
        base = baseline_counts.get(value, 0)
        ratio = math.inf if base == 0 else count / base
        if ratio >= threshold_ratio:
            surges.append({
                "value": value,
                "baseline_count": base,
                "current_count": count,
                "ratio": ratio,
            })
    return surges


def detect_new_value_appearance(
    values: Any,
    *,
    known_values: Any,
) -> list[dict[str, Any]]:
    """Sinaliza o primeiro aparecimento de um valor novo na série.

    Devolve, para cada valor que não está em ``known_values``, o índice da
    sua primeira ocorrência.
    """
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValidationError("values must be a sequence")
    if isinstance(known_values, (str, bytes)) or not isinstance(known_values, Iterable):
        raise ValidationError("known_values must be a collection")
    known = set(known_values)
    seen: set[Any] = set()
    new: list[dict[str, Any]] = []
    for index, value in enumerate(values):
        try:
            hash(value)
        except TypeError as exc:
            raise ValidationError("values must be hashable") from exc
        if value not in known and value not in seen:
            seen.add(value)
            new.append({"value": value, "first_index": index})
    return new


def detect_value_disappearance(
    values: Any,
    *,
    expected_values: Any,
) -> list[dict[str, Any]]:
    """Sinaliza o desaparecimento de um valor antes constante na série.

    Devolve os valores de ``expected_values`` que não aparecem nenhuma vez
    em ``values``.
    """
    if isinstance(values, (str, bytes)) or not isinstance(values, Iterable):
        raise ValidationError("values must be a sequence")
    if isinstance(expected_values, (str, bytes)) or not isinstance(expected_values, Iterable):
        raise ValidationError("expected_values must be a collection")
    present = set(values)
    return [
        {"value": value, "present": False}
        for value in expected_values
        if value not in present
    ]


# ---------------------------------------------------------------------------
# Comparações e calendário
# ---------------------------------------------------------------------------

def _compare_series(
    current: Any,
    previous: Any,
    *,
    tolerance: float,
    current_label: str,
    previous_label: str,
) -> dict[str, Any]:
    current_values = _series(current, current_label)
    previous_values = _series(previous, previous_label)
    if len(current_values) != len(previous_values):
        raise ValidationError("both series must have the same length")
    if tolerance < 0:
        raise ValidationError("tolerance must not be negative")
    points: list[dict[str, Any]] = []
    deviations: list[float] = []
    for index, (cur, prev) in enumerate(zip(current_values, previous_values)):
        deviation = _relative_deviation(cur, prev)
        deviations.append(abs(deviation))
        points.append({
            "index": index,
            "current": cur,
            "previous": prev,
            "deviation": deviation,
            "anomalous": abs(deviation) > tolerance,
        })
    anomalous = [p for p in points if p["anomalous"]]
    return {
        "points": points,
        "anomalous_count": len(anomalous),
        "max_deviation": max(deviations) if deviations else 0.0,
        "mean_deviation": _mean(deviations) if deviations else 0.0,
    }


def compare_day_over_day_series(
    today: Any,
    yesterday: Any,
    *,
    tolerance: float = 0.25,
) -> dict[str, Any]:
    """Compara a série de hoje com a de ontem ponto a ponto.

    As séries precisam ter o mesmo tamanho; cada ponto traz o desvio
    relativo e um sinalizador de anomalia acima de ``tolerance``.
    """
    return _compare_series(today, yesterday, tolerance=tolerance,
                           current_label="today", previous_label="yesterday")


def compare_week_over_week_series(
    this_week: Any,
    last_week: Any,
    *,
    tolerance: float = 0.25,
) -> dict[str, Any]:
    """Compara a série desta semana com a da semana anterior ponto a ponto."""
    return _compare_series(this_week, last_week, tolerance=tolerance,
                           current_label="this_week", previous_label="last_week")


def detect_weekend_anomaly(
    weekday_values: Any,
    weekend_values: Any,
    *,
    threshold_z: float = 2.0,
) -> dict[str, Any]:
    """Detecta atividade anômala em fim de semana contra o padrão.

    Compara a média do fim de semana com a média e o desvio padrão dos dias
    úteis; z-scores além de ``threshold_z`` indicam anomalia.
    """
    weekdays = _series(weekday_values, "weekday_values")
    weekend = _series(weekend_values, "weekend_values")
    if threshold_z <= 0:
        raise ValidationError("threshold_z must be positive")
    mean = _mean(weekdays)
    std = _std(weekdays)
    if std == 0:
        # Base sem variação: usa 1% da média como piso para não tratar
        # qualquer desvio mínimo como anomalia infinita.
        std = 0.01 * abs(mean) if mean else 1.0
    weekend_mean = _mean(weekend)
    z = _zscore(weekend_mean, mean, std)
    return {
        "weekday_mean": mean,
        "weekday_std": std,
        "weekend_mean": weekend_mean,
        "z_score": z,
        "anomalous": abs(z) >= threshold_z,
        "direction": "alta" if z > 0 else ("baixa" if z < 0 else "estavel"),
    }


def detect_holiday_baseline_shift(
    series: Any,
    *,
    holiday_indices: Any,
    tolerance: float = 0.25,
) -> dict[str, Any]:
    """Ajusta a linha de base para feriados e registra o deslocamento.

    A linha de base vem dos índices fora de ``holiday_indices``; a média
    dos feriados é comparada com ela e o deslocamento relativo é registrado.
    """
    values = _series(series)
    if isinstance(holiday_indices, (str, bytes)) or not isinstance(holiday_indices, Iterable):
        raise ValidationError("holiday_indices must be a collection of indexes")
    holidays = set()
    for index in holiday_indices:
        if isinstance(index, bool) or not isinstance(index, int):
            raise ValidationError("holiday_indices must contain integers")
        if not 0 <= index < len(values):
            raise ValidationError("holiday index out of range")
        holidays.add(index)
    if not holidays:
        raise ValidationError("at least one holiday index is needed")
    if len(holidays) >= len(values):
        raise ValidationError("at least one non-holiday point is needed for the baseline")
    if tolerance < 0:
        raise ValidationError("tolerance must not be negative")
    baseline = [v for i, v in enumerate(values) if i not in holidays]
    holiday_values = [values[i] for i in sorted(holidays)]
    baseline_mean = _mean(baseline)
    holiday_mean = _mean(holiday_values)
    shift = _relative_deviation(holiday_mean, baseline_mean)
    return {
        "baseline_mean": baseline_mean,
        "holiday_mean": holiday_mean,
        "shift_ratio": shift,
        "shifted": abs(shift) > tolerance,
        "holiday_indices": sorted(holidays),
    }


# ---------------------------------------------------------------------------
# Forma da série
# ---------------------------------------------------------------------------

def smooth_series_noise(
    series: Any,
    *,
    window: int = 3,
) -> list[float]:
    """Suaviza o ruído da série para revelar a tendência subjacente.

    Média móvel trailing de ``window`` pontos; no início da série a janela
    é menor, usando só os pontos disponíveis.
    """
    values = _series(series)
    if window < 1:
        raise ValidationError("window must be at least 1")
    return [
        _mean(values[max(0, index - window + 1):index + 1])
        for index in range(len(values))
    ]


def detrend_series_values(series: Any) -> list[float]:
    """Remove a tendência da série para isolar desvios pontuais.

    Ajusta uma reta por mínimos quadrados e devolve os resíduos, ou seja,
    cada valor menos o valor da reta naquele ponto.
    """
    values = _series(series)
    if len(values) < 2:
        raise ValidationError("series needs at least 2 points to detrend")
    n = len(values)
    mean_x = (n - 1) / 2.0
    mean_y = _mean(values)
    denom = sum((x - mean_x) ** 2 for x in range(n))
    slope = sum((x - mean_x) * (y - mean_y) for x, y in enumerate(values)) / denom
    intercept = mean_y - slope * mean_x
    return [y - (intercept + slope * x) for x, y in enumerate(values)]


def compute_series_volatility(series: Any) -> dict[str, Any]:
    """Calcula a volatilidade da série para calibrar limiares de alerta.

    Devolve média, desvio padrão, coeficiente de variação, mínimo, máximo
    e amplitude da série.
    """
    values = _series(series)
    mean = _mean(values)
    std = _std(values)
    return {
        "count": len(values),
        "mean": mean,
        "std": std,
        "coefficient_of_variation": std / mean if mean else 0.0,
        "min": min(values),
        "max": max(values),
        "range": max(values) - min(values),
    }


def flag_series_outliers(
    series: Any,
    *,
    method: str = "iqr",
    threshold: float = 1.5,
) -> list[dict[str, Any]]:
    """Marca pontos fora do intervalo esperado da série.

    ``method="iqr"`` usa as cercas de Tukey (``threshold`` vezes o intervalo
    interquartil além de Q1/Q3); ``method="zscore"`` marca pontos cujo
    z-score absoluto passa de ``threshold``.
    """
    values = _series(series)
    if method not in ("iqr", "zscore"):
        raise ValidationError("method must be 'iqr' or 'zscore'")
    if threshold <= 0:
        raise ValidationError("threshold must be positive")
    outliers: list[dict[str, Any]] = []
    if method == "iqr":
        quartiles = statistics.quantiles(values, n=4, method="inclusive")
        q1, q3 = quartiles[0], quartiles[2]
        iqr = q3 - q1
        low = q1 - threshold * iqr
        high = q3 + threshold * iqr
        for index, value in enumerate(values):
            if value < low or value > high:
                outliers.append({
                    "index": index,
                    "value": value,
                    "method": "iqr",
                    "bound_low": low,
                    "bound_high": high,
                })
    else:
        mean = _mean(values)
        std = _std(values)
        for index, value in enumerate(values):
            z = _zscore(value, mean, std)
            if abs(z) > threshold:
                outliers.append({
                    "index": index,
                    "value": value,
                    "method": "zscore",
                    "z_score": z,
                })
    return outliers
