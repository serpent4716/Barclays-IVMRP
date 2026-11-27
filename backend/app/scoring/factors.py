"""Risk factor formatting."""


def format_factors(raw_factors):
    return [
        dict(
            factor=n,
            value=v,
            points=round(p, 1),
            max_points=m,
            impact='HIGH' if p / m >= 0.6 else 'MEDIUM' if p / m >= 0.3 else 'LOW'
        )
        for n, v, p, m in raw_factors
    ]
