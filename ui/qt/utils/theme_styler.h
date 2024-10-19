/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef THEME_STYLER_H
#define THEME_STYLER_H

#include <QProxyStyle>

class ThemeStyler : public QProxyStyle {
    Q_OBJECT
public:
    ThemeStyler(QStyle *style = nullptr);
    ThemeStyler(const QString &key);

    int styleHint(StyleHint hint, const QStyleOption *option = nullptr,
        const QWidget *widget = nullptr, QStyleHintReturn *returnData = nullptr) const override;

    static QString buttonStyleSheet(const QString &objectname, const QColor &baseColor);

    void drawPrimitive(QStyle::PrimitiveElement element, const QStyleOption *option, QPainter *p, const QWidget *widget = nullptr) const override;
    QRect subElementRect(SubElement sr, const QStyleOption *opt, const QWidget *widget) const override;
};


#endif /* THEME_STYLER_H */
