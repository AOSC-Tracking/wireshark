/** @file
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "ui/qt/utils/theme_styler.h"

#include <ui/qt/utils/theme_manager.h>
#include <ui/qt/utils/themes/color_math.h>

#include <QColor>
#include <QDebug>
#include <QPainter>
#include <QStyleOption>

ThemeStyler::ThemeStyler(QStyle *style) : QProxyStyle(style)
{
}

ThemeStyler::ThemeStyler(const QString &key) : QProxyStyle(key)
{
}

int ThemeStyler::styleHint(StyleHint hint, const QStyleOption *option,
    const QWidget *widget, QStyleHintReturn *returnData) const
{
    if (hint == QStyle::SH_MessageBox_TextInteractionFlags)
            return QProxyStyle::styleHint(hint, option, widget, returnData) | Qt::TextSelectableByMouse;
    return QProxyStyle::styleHint(hint, option, widget, returnData);
}

QString ThemeStyler::buttonStyleSheet(const QString &objectname, const QColor &baseColor)
{
    QString buttonStyle = QStringLiteral(
        "QPushButton#%1%2 { "
        "    background-color: %3; "
        "    color: %4; "
        "}");

    QColor hoverColor = ColorMath::darken(baseColor, 12);
    QColor pressedColor = ColorMath::darken(baseColor, 20);

    QString resultStyle = buttonStyle.arg(objectname, "", baseColor.name(), ColorMath::contrastingText(baseColor).name());
    resultStyle += buttonStyle.arg(objectname, ":hover", hoverColor.name(), ColorMath::contrastingText(hoverColor).name());
    resultStyle += buttonStyle.arg(objectname, ":pressed", pressedColor.name(), ColorMath::contrastingText(baseColor).name());

    return resultStyle;
}

void ThemeStyler::drawPrimitive(QStyle::PrimitiveElement element, const QStyleOption *option, QPainter *p, const QWidget *widget) const
{
    if (element == QStyle::PE_IndicatorBranch) {
        /* Customize PE_IndicatorBranch appearance to suit row size. */
        const bool children = option->state & QStyle::State_Children;

        if (children) {
            const bool open = option->state & QStyle::State_Open;
            const bool selected = option->state & QStyle::State_Selected;
            float size = std::min(option->rect.width(), option->rect.height());
            const float smallCellFraction = 2.2f;
            const float largeCellFraction = 5.0f;
            const float sensibleSize = 3.0f;
            QPolygon arrow;
            QColor color;

            /* Draw a disclosure widget. */
            if (size < sensibleSize * smallCellFraction)
                size /= smallCellFraction; /* Small cell: The arrow should occupy most of the space. */
            else if (size < sensibleSize * largeCellFraction)
                size = sensibleSize;
            else
                size /= largeCellFraction; /* Large cell: The arrow should occupy a smaller proportion of the space. */

            if (open)
                /* v */
                arrow << QPoint(-size, 0.0f) << QPoint(0.0f, size) << QPoint(size, 0.0f);
            else
                /* > */
                arrow << QPoint(0.0f, size) << QPoint(size, 0.0f) << QPoint(0.0f, -size);

            arrow.translate(QRect(option->rect).center() - arrow.boundingRect().center());

            if (selected)
                color = option->palette.highlightedText().color();
            else {
                color = option->palette.windowText().color();
                if (!open)
                    /* Less emphasis for closed branches. */
                    color = ColorMath::mix(color, option->palette.base().color(), 0.35f);
            }
            p->setRenderHints(QPainter::Antialiasing);
            p->setPen(QPen(color, 0.5f + size / 3.0f, Qt::SolidLine, Qt::SquareCap, Qt::MiterJoin));
            p->drawPolyline(arrow);
        }
    } else
        QProxyStyle::drawPrimitive(element, option, p, widget);
}

QRect ThemeStyler::subElementRect(SubElement sr, const QStyleOption *opt, const QWidget *widget) const
{
    if (sr == SE_TreeViewDisclosureItem)
        /* Bypass any platform-specific style adjustments to the sub-element bounds. */
        return opt->rect;
    return QProxyStyle::subElementRect(sr, opt, widget);
}
