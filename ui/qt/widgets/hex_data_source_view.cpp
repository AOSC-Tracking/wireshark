/* hex_data_source_view.cpp
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

// Some code based on QHexView by Evan Teran
// https://github.com/eteran/qhexview/

#include "hex_data_source_view.h"

#include <wsutil/str_util.h>

#include <app/application_flavor.h>
#include <wsutil/utf8_entities.h>

#include <ui/qt/utils/color_utils.h>
#include "main_application.h"
#include "ui/recent.h"

#include <glib.h>

#include <QActionGroup>
#include <QMouseEvent>
#include <QPainter>
#include <QScreen>
#include <QScrollBar>
#include <QStyle>
#include <QStyleOption>
#include <QTextLayout>
#include <QWindow>

// To do:
// - Add recent settings and context menu items to show/hide the offset.
// - Add a UTF-8 and possibly UTF-xx option to the ASCII display.
// - Move more common metrics to DataPrinter.

// Alternative implementations:
// - Pre-draw all of our characters and paint our display using pixmap
//   copying? That would make this behave like a terminal screen, which
//   is what we ultimately want.
// - Use QGraphicsView + QGraphicsScene + QGraphicsTextItem instead?

Q_DECLARE_METATYPE(bytes_view_type)
Q_DECLARE_METATYPE(bytes_encoding_type)
Q_DECLARE_METATYPE(DataPrinter::DumpType)

HexDataSourceView::HexDataSourceView(const QByteArray &data, packet_char_enc encoding, QWidget *parent) :
    BaseDataSourceView(data, parent),
    layout_(new QTextLayout()),
    layout_dirty_(false),
    encoding_(encoding),
    hovered_byte_offset_(-1),
    marked_byte_offset_(-1),
    selected_byte_offset_(-1),
    proto_start_(0),
    proto_len_(0),
    field_start_(0),
    field_len_(0),
    field_a_start_(0),
    field_a_len_(0),
    show_offset_(true),
    show_hex_(true),
    show_ascii_(true),
    row_width_(recent.gui_bytes_view == BYTES_BITS ? 8 : 16),
    em_width_(0),
    line_height_(0),
    allow_hover_selection_(!recent.gui_allow_hover_selection)
{
    layout_->setCacheEnabled(true);

    offset_normal_fg_ = ColorUtils::alphaBlend(palette().windowText(), palette().window(), 0.35);
    offset_field_fg_ = ColorUtils::alphaBlend(palette().windowText(), palette().window(), 0.65);
    ctx_menu_.setToolTipsVisible(true);

    window()->winId(); // Required for screenChanged? https://phabricator.kde.org/D20171
    connect(window()->windowHandle(), &QWindow::screenChanged, viewport(), [=](const QScreen *) { viewport()->update(); });

    setMouseTracking(true);

#ifdef Q_OS_MAC
    setAttribute(Qt::WA_MacShowFocusRect, true);
#endif
}

HexDataSourceView::~HexDataSourceView()
{
    ctx_menu_.clear();
    delete(layout_);
}

void HexDataSourceView::createContextMenu()
{

    action_allow_hover_selection_ = ctx_menu_.addAction(tr("Allow hover highlighting"));
    action_allow_hover_selection_->setCheckable(true);
    action_allow_hover_selection_->setChecked(true);
    connect(action_allow_hover_selection_, &QAction::toggled, this, &HexDataSourceView::toggleHoverAllowed);
    ctx_menu_.addSeparator();

    QActionGroup * copy_actions = DataPrinter::copyActions(this);
    ctx_menu_.addActions(copy_actions->actions());
    ctx_menu_.addSeparator();

    QActionGroup * format_actions = new QActionGroup(this);
    action_bytes_hex_ = format_actions->addAction(tr("Show bytes as hexadecimal"));
    action_bytes_hex_->setData(QVariant::fromValue(BYTES_HEX));
    action_bytes_hex_->setCheckable(true);

    action_bytes_dec_ = format_actions->addAction(tr("…as decimal"));
    action_bytes_dec_->setData(QVariant::fromValue(BYTES_DEC));
    action_bytes_dec_->setCheckable(true);

    action_bytes_oct_ = format_actions->addAction(tr("…as octal"));
    action_bytes_oct_->setData(QVariant::fromValue(BYTES_OCT));
    action_bytes_oct_->setCheckable(true);

    action_bytes_bits_ = format_actions->addAction(tr("…as bits"));
    action_bytes_bits_->setData(QVariant::fromValue(BYTES_BITS));
    action_bytes_bits_->setCheckable(true);

    ctx_menu_.addActions(format_actions->actions());
    connect(format_actions, &QActionGroup::triggered, this, &HexDataSourceView::setHexDisplayFormat);

    ctx_menu_.addSeparator();

    QActionGroup * encoding_actions = new QActionGroup(this);
    if (application_flavor_is_wireshark()) {
        action_bytes_enc_from_packet_ = encoding_actions->addAction(tr("Show text as frame encoding"));
    } else {
        action_bytes_enc_from_packet_ = encoding_actions->addAction(tr("Show text based on event"));
    }
    action_bytes_enc_from_packet_->setData(QVariant::fromValue(BYTES_ENC_FROM_PACKET));
    action_bytes_enc_from_packet_->setCheckable(true);

    action_bytes_enc_ascii_ = encoding_actions->addAction(tr("…as ASCII"));
    action_bytes_enc_ascii_->setData(QVariant::fromValue(BYTES_ENC_ASCII));
    action_bytes_enc_ascii_->setCheckable(true);

    action_bytes_enc_ebcdic_ = encoding_actions->addAction(tr("…as EBCDIC"));
    action_bytes_enc_ebcdic_->setData(QVariant::fromValue(BYTES_ENC_EBCDIC));
    action_bytes_enc_ebcdic_->setCheckable(true);

    action_bytes_enc_utf8_ = encoding_actions->addAction(tr("…as UTF-8"));
    action_bytes_enc_utf8_->setData(QVariant::fromValue(BYTES_ENC_UTF8));
    action_bytes_enc_utf8_->setCheckable(true);

    updateContextMenu();

    ctx_menu_.addActions(encoding_actions->actions());
    connect(encoding_actions, &QActionGroup::triggered, this, &HexDataSourceView::setCharacterEncoding);
}

void HexDataSourceView::toggleHoverAllowed(bool checked)
{
    allow_hover_selection_ = ! checked;
    recent.gui_allow_hover_selection = checked;
}

void HexDataSourceView::updateContextMenu()
{
    if (ctx_menu_.isEmpty()) {
        return;
    }

    action_allow_hover_selection_->setChecked(recent.gui_allow_hover_selection);

    switch (recent.gui_bytes_view) {
    case BYTES_HEX:
        action_bytes_hex_->setChecked(true);
        break;
    case BYTES_BITS:
        action_bytes_bits_->setChecked(true);
        break;
    case BYTES_DEC:
        action_bytes_dec_->setChecked(true);
        break;
    case BYTES_OCT:
        action_bytes_oct_->setChecked(true);
        break;
    }

    switch (recent.gui_bytes_encoding) {
    case BYTES_ENC_FROM_PACKET:
        action_bytes_enc_from_packet_->setChecked(true);
        break;
    case BYTES_ENC_ASCII:
        action_bytes_enc_ascii_->setChecked(true);
        break;
    case BYTES_ENC_EBCDIC:
        action_bytes_enc_ebcdic_->setChecked(true);
        break;
    case BYTES_ENC_UTF8:
        action_bytes_enc_utf8_->setChecked(true);
        break;
    }
}

bool HexDataSourceView::decodeUtf8Char(int offset, gunichar &uc, int &len)
{
    if (offset < 0 || offset >= data_.size()) {
        return false;
    }

    const char *utf8_start = (const char *)(data_.constData() + offset);
    int remaining = (int)(data_.size() - offset);
    uc = g_utf8_get_char_validated(utf8_start, remaining);

    if (uc == (gunichar)-1 || uc == (gunichar)-2) {
        len = 1;
        return false;
    }

    const char *next_char = g_utf8_next_char(utf8_start);
    len = (int)(next_char - utf8_start);
    return true;
}

bool HexDataSourceView::isPartOfHoveredUtf8Char(int byte_offset) {
    if (hovered_byte_offset_ < 0 || hovered_byte_offset_ > data_.size() || byte_offset < 0) {
        return false;
    }

    // Non-UTF8: simple match
    if (recent.gui_bytes_encoding != BYTES_ENC_UTF8)
        return byte_offset == hovered_byte_offset_;

    // UTF-8: find codepoint start
    int s = hovered_byte_offset_;
    while (s > 0 && (data_[s] & 0xC0) == 0x80)
        s--;

    gunichar uc;
    int len;
    if (!decodeUtf8Char(s, uc, len)) {
        return byte_offset == hovered_byte_offset_; // invalid UTF-8 fallback
    }

    // Check if byte_offset is within [char_start, char_start + char_len)
    return byte_offset >= s && byte_offset < s + len;
}

bool HexDataSourceView::isPartOfMarkedUtf8Char(int byte_offset) {
    if (marked_byte_offset_ < 0 || marked_byte_offset_ >= data_.size() ||byte_offset < 0) {
        return false;
    }

    // Non-UTF8: simple match
    if (recent.gui_bytes_encoding != BYTES_ENC_UTF8)
        return byte_offset == marked_byte_offset_;

    // UTF-8: find codepoint start
    int s = marked_byte_offset_;
    while (s > 0 && (data_[s] & 0xC0) == 0x80)
        s--;

    gunichar uc;
    int len;
    if (!decodeUtf8Char(s, uc, len)) {
        return byte_offset == marked_byte_offset_; // invalid UTF-8 fallback
    }

    // Check if byte_offset is within [char_start, char_start + char_len)
    return byte_offset >= s && byte_offset < s + len;
}

int HexDataSourceView::byteOffsetAtPixelDynamic(QPoint /*pos*/, int row_offset, int x)
{
    // We need to build the line exactly as drawLine does to get accurate pixel
    // positions This ensures our x coordinate mapping matches the actual display

    LineLayout layout = computeLineLayout(row_offset, true);

    int col = layout.x_pos_to_column.value(x, -1);
    if (col < 0) {
        return -1;
    }

    int byte = row_offset + col;
    if (byte >= data_.size()) {
        return -1;
    }
    return byte;
}

void HexDataSourceView::markProtocol(int start, int length)
{
    proto_start_ = start;
    proto_len_ = length;
    viewport()->update();
}

void HexDataSourceView::markField(int start, int length, bool scroll_to)
{
    field_start_ = start;
    field_len_ = length;
    // This might be called as a result of (de)selecting a proto tree
    // item, so take us out of marked mode.
    marked_byte_offset_ = -1;
    if (scroll_to) {
        scrollToByte(start);
    }
    viewport()->update();
}

void HexDataSourceView::saveSelected(int start)
{
    selected_byte_offset_ = start;
}

void HexDataSourceView::markAppendix(int start, int length)
{
    field_a_start_ = start;
    field_a_len_ = length;
    viewport()->update();
}

void HexDataSourceView::unmarkField()
{
    proto_start_ = 0;
    proto_len_ = 0;
    field_start_ = 0;
    field_len_ = 0;
    marked_byte_offset_ = -1;
    field_a_start_ = 0;
    field_a_len_ = 0;
    viewport()->update();
}

void HexDataSourceView::setMonospaceFont(const QFont &mono_font)
{
    QFont int_font(mono_font);

    setFont(int_font);
    viewport()->setFont(int_font);
    layout_->setFont(int_font);

    if (isVisible()) {
        updateLayoutMetrics();
        updateScrollbars();
        viewport()->update();
    } else {
        layout_dirty_ = true;
    }
}

void HexDataSourceView::updateByteViewSettings()
{
    row_width_ = recent.gui_bytes_view == BYTES_BITS ? 8 : 16;

    updateContextMenu();
    updateScrollbars();
    viewport()->update();
}

void HexDataSourceView::paintEvent(QPaintEvent *)
{
    updateLayoutMetrics();

    QPainter painter(viewport());
    painter.translate(-horizontalScrollBar()->value() * em_width_, 0);

    // Pixel offset of this row
    int row_y = 0;

    // Starting byte offset
    int offset = verticalScrollBar()->value() * row_width_;

    // Clear the area
    painter.fillRect(viewport()->rect(), palette().base());

    // Offset background. We want the entire height to be filled.
    if (show_offset_) {
        QRect offset_rect = QRect(viewport()->rect());
        offset_rect.setWidth(offsetPixels());
        painter.fillRect(offset_rect, palette().window());
    }

    if (data_.isEmpty()) {
        return;
    }

    // Data rows
    int widget_height = height();
    painter.save();

    x_pos_to_column_.clear();
    while ((int) (row_y + line_height_) < widget_height && offset < (int) data_.size()) {
        drawLine(&painter, offset, row_y);
        offset += row_width_;
        row_y += line_height_;
    }

    painter.restore();

    // We can't do this in drawLine since the next line might draw over our rect.
    // This looks best when our highlight and background have similar lightnesses.
    // We might want to set a composition mode when that's not the case.
    if (!hover_outlines_.isEmpty()) {
        qreal pen_width = 1.0;
        qreal hover_alpha = 0.6;
        QPen ho_pen;
        QColor ho_color = palette().text().color();
        if (marked_byte_offset_ < 0) {
            hover_alpha = 0.3;
            if (devicePixelRatio() > 1) {
                pen_width = 0.5;
            }
        }
        ho_pen.setWidthF(pen_width);
        ho_color.setAlphaF(hover_alpha);
        ho_pen.setColor(ho_color);

        painter.save();
        painter.setPen(ho_pen);
        painter.setBrush(Qt::NoBrush);
        foreach (QRect ho_rect, hover_outlines_) {
            // These look good on retina and non-retina displays on macOS.
            // We might want to use fontMetrics numbers instead.
            ho_rect.adjust(-1, 0, -1, -1);
            painter.drawRect(ho_rect);
        }
        painter.restore();
    }
    hover_outlines_.clear();

    QStyleOptionFocusRect option;
    option.initFrom(this);
    style()->drawPrimitive(QStyle::PE_FrameFocusRect, &option, &painter, this);
}

void HexDataSourceView::resizeEvent(QResizeEvent *)
{
    updateScrollbars();
}

void HexDataSourceView::showEvent(QShowEvent *)
{
    if (layout_dirty_) {
        updateLayoutMetrics();
        updateScrollbars();
        viewport()->update();
        layout_dirty_ = false;
    }
}

void HexDataSourceView::mousePressEvent (QMouseEvent *event) {
    if (data_.isEmpty() || !event || event->button() != Qt::LeftButton) {
        return;
    }

    // byteSelected does the following:
    // - Triggers selectedFieldChanged in ProtoTree, which clears the
    //   selection and selects the corresponding (or no) item.
    // - The new tree selection triggers markField, which clobbers
    //   marked_byte_offset_.

    const bool hover_mode = marked_byte_offset_ < 0;
    const int byte_offset = byteOffsetAtPixel(event->pos());
    setUpdatesEnabled(false);
    emit byteSelected(byte_offset);
    selected_byte_offset_ = byte_offset;
    if (hover_mode && byte_offset >= 0) {
        // Switch to marked mode.
        hovered_byte_offset_ = -1;
        marked_byte_offset_ = byte_offset;
        viewport()->update();
    } else {
        // Back to hover mode.
        mouseMoveEvent(event);
    }
    setUpdatesEnabled(true);
}

void HexDataSourceView::mouseMoveEvent(QMouseEvent *event)
{
    if (marked_byte_offset_ >= 0 || allow_hover_selection_ ||
        (!allow_hover_selection_ && event->modifiers() & Qt::ControlModifier)) {
        return;
    }

    hovered_byte_offset_ = byteOffsetAtPixel(event->pos());
    emit byteHovered(hovered_byte_offset_);
    viewport()->update();
}

void HexDataSourceView::leaveEvent(QEvent *event)
{
    hovered_byte_offset_ = -1;
    emit byteHovered(hovered_byte_offset_);

    emit byteSelected(selected_byte_offset_);

    viewport()->update();
    QAbstractScrollArea::leaveEvent(event);
}

void HexDataSourceView::contextMenuEvent(QContextMenuEvent *event)
{
    if (ctx_menu_.isEmpty()) {
        createContextMenu();
    }
    ctx_menu_.popup(event->globalPos());
}

// Private

const int HexDataSourceView::separator_interval_ = DataPrinter::separatorInterval();

void HexDataSourceView::updateLayoutMetrics()
{
    em_width_  = stringWidth("M");
    // We might want to match ProtoTree::rowHeight.
    line_height_ = viewport()->fontMetrics().lineSpacing();
}

int HexDataSourceView::stringWidth(const QString &line)
{
    return viewport()->fontMetrics().horizontalAdvance(line);
}

// construct parts(e.g. offset, hex, ascii/utf8 chars) of a line
// - x_pos_to_column: map from pixel x position to byte column index
// - line:
void HexDataSourceView::appendToLine(LineLayout &layout, const QString &text, int byte_index, int byte_length, bool build_x_pos, LinePart part)
{
    if (part == LinePart::Ascii && byte_index >= 0 && byte_length > 0) {
        int required_size = byte_index + byte_length;
        if (layout.byte_to_char_idx.length() < required_size) {
            layout.byte_to_char_idx += QVector<int>().fill(-1, required_size - layout.byte_to_char_idx.length());
        }

        for (int i = 0; i < byte_length; i++) {
            layout.byte_to_char_idx[byte_index + i] = (int)layout.line.length();
        }
    }

    layout.line += text;

    if (build_x_pos) {
        if (part == LinePart::Slop) {
            int slop = em_width_ / 2;
            layout.x_pos_to_column += QVector<int>().fill(-1, slop);
        } else {
            layout.x_pos_to_column += QVector<int>().fill(byte_index, stringWidth(layout.line) - layout.x_pos_to_column.size());
        }
    }
}

HexDataSourceView::LineLayout HexDataSourceView::computeLineLayout(int row_offset, bool build_x_pos)
{
    LineLayout layout;
    if (data_.isEmpty()) {
        return layout;
    }

    int tvb_len = static_cast<int>(data_.size());
    int max_tvb_pos = qMin(row_offset + row_width_, tvb_len) - 1;

    static const char hexchars[16] = {
        '0', '1', '2', '3', '4', '5', '6', '7',
        '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

    HighlightMode offset_mode = ModeOffsetNormal;

    // Offset.
    if (show_offset_) {
        QString offset_str = QStringLiteral(" %1 ").arg(row_offset, offsetChars(false), 16, QChar('0'));
        appendToLine(layout, offset_str, -1, -1, build_x_pos, LinePart::Offset);
    }

    // Hex
    if (show_hex_) {
        int ascii_start = static_cast<int>(layout.line.length()) + DataPrinter::hexChars() + 3;
        // Extra hover space before and after each byte.
        appendToLine(layout, "", -1, -1, build_x_pos, LinePart::Slop);

        unsigned char c;

        for (int tvb_pos = row_offset; tvb_pos <= max_tvb_pos; tvb_pos++) {
            appendToLine(layout, " ", -1, -1, build_x_pos, LinePart::Hex);
            /* insert a space every separator_interval_ bytes */
            if ((tvb_pos != row_offset) && ((tvb_pos % separator_interval_) == 0)) {
                appendToLine(layout, " ", tvb_pos - row_offset - 1, 1, build_x_pos, LinePart::Hex);
            }

            QString val_str;
            switch (recent.gui_bytes_view) {
                case BYTES_HEX:
                    val_str += hexchars[(data_[tvb_pos] & 0xf0) >> 4];
                    val_str += hexchars[data_[tvb_pos] & 0x0f];
                    break;
                case BYTES_BITS:
                    /* XXX, bitmask */
                    for (int j = 7; j >= 0; j--) {
                        val_str += (data_[tvb_pos] & (1 << j)) ? '1' : '0';
                    }
                    break;
                case BYTES_DEC:
                    c = data_[tvb_pos];
                    val_str += c < 100 ? ' ' : hexchars[c / 100];
                    val_str += c < 10 ? ' ' : hexchars[(c / 10) % 10];
                    val_str += hexchars[c % 10];
                    break;
                case BYTES_OCT:
                    val_str += hexchars[(data_[tvb_pos] & 0xc0) >> 6];
                    val_str += hexchars[(data_[tvb_pos] & 0x38) >> 3];
                    val_str += hexchars[data_[tvb_pos] & 0x07];
                    break;
            }

            appendToLine(layout, val_str, tvb_pos - row_offset, 1, build_x_pos, LinePart::Hex);
            appendToLine(layout, "", -1, -1, build_x_pos, LinePart::Slop);

            if (isPartOfHoveredUtf8Char(tvb_pos) || isPartOfMarkedUtf8Char(tvb_pos)) {
                int ho_len;
                switch (recent.gui_bytes_view) {
                    case BYTES_HEX:
                        ho_len = 2;
                        break;
                    case BYTES_BITS:
                        ho_len = 8;
                        break;
                    case BYTES_DEC:
                    case BYTES_OCT:
                        ho_len = 3;
                        break;
                    default:
                        ws_assert_not_reached();
                }
                // Approximate rect using font metrics
                QRect ho_rect = QRect(0, 0, stringWidth(layout.line.right(ho_len)), line_height_);
                ho_rect.moveRight(stringWidth(layout.line));
                layout.hover_outlines.append(ho_rect);
            }
        }
        appendToLine(layout, QString(ascii_start - layout.line.length(), ' '), -1, -1, build_x_pos, LinePart::Hex);

        addHexFormatRange(layout.fmt_list, proto_start_, proto_len_, row_offset, max_tvb_pos, ModeProtocol);
        if (addHexFormatRange(layout.fmt_list, field_start_, field_len_, row_offset, max_tvb_pos, ModeField)) {
            offset_mode = ModeOffsetField;
        }
        addHexFormatRange(layout.fmt_list, field_a_start_, field_a_len_, row_offset, max_tvb_pos, ModeField);
    }

    // ASCII
    if (show_ascii_) {
        bool in_non_printable = false;
        int np_start = 0;
        int np_len = 0;
        char c;
        int bytes_enc;

        int tvb_pos = row_offset;

        if (recent.gui_bytes_encoding == BYTES_ENC_FROM_PACKET) {
            switch (encoding_) {
                case PACKET_CHAR_ENC_CHAR_ASCII:
                    bytes_enc = BYTES_ENC_ASCII;
                    break;
                case PACKET_CHAR_ENC_CHAR_EBCDIC:
                    bytes_enc = BYTES_ENC_EBCDIC;
                    break;
                default:
                    ws_assert_not_reached();
            }
        } else {
            bytes_enc = recent.gui_bytes_encoding;
        }
        bool use_utf8 = (recent.gui_bytes_encoding == BYTES_ENC_UTF8);

        while (tvb_pos <= max_tvb_pos) {
            // Skip UTF-8 continuation bytes (bytes with pattern 10xxxxxx)
            if (use_utf8 && tvb_pos <= max_tvb_pos && (data_[tvb_pos] & 0xC0) == 0x80) {
                appendToLine(layout, " ", -1, -1, build_x_pos, LinePart::Ascii);
                tvb_pos++;
                continue;
            }

            /* insert a space every separator_interval_ bytes */
            if (!use_utf8 && (tvb_pos != row_offset) && ((tvb_pos % separator_interval_) == 0)) {
                appendToLine(layout, " ", tvb_pos - row_offset - 1, 1, build_x_pos, LinePart::Ascii);
            }

            int bytes_consumed = 1;
            QString char_str;

            if (bytes_enc == BYTES_ENC_UTF8) {
                // Try to decode UTF-8 character
                gunichar uc;
                int full_char_len;

                if (decodeUtf8Char(tvb_pos, uc, full_char_len)) {
                    // Check if the UTF-8 character would cross row boundary
                    int bytes_in_current_row = max_tvb_pos - tvb_pos + 1;

                    if (full_char_len > bytes_in_current_row) {
                        // Character crosses row boundary Consume only bytes in current row
                        bytes_consumed = bytes_in_current_row;
                    } else {
                        // Character fits in current row
                        bytes_consumed = full_char_len;
                    }

                    if (g_unichar_isprint(uc) && !g_unichar_iscntrl(uc)) {
                        char32_t uc32 = (char32_t)uc;
                        char_str = QString::fromUcs4(&uc32, 1);
                    } else {
                        char_str = UTF8_MIDDLE_DOT;
                    }
                } else {
                    // Invalid UTF-8 sequence
                    char_str = UTF8_MIDDLE_DOT;
                    bytes_consumed = 1;
                }
            } else {
                // ASCII or EBCDIC mode
                switch (bytes_enc) {
                    case BYTES_ENC_EBCDIC:
                        c = EBCDIC_to_ASCII1(data_[tvb_pos]);
                        break;
                    case BYTES_ENC_ASCII:
                    default:
                        c = data_[tvb_pos];
                        break;
                }

                if (g_ascii_isprint(c)) {
                    char_str = c;
                } else {
                    char_str = UTF8_MIDDLE_DOT;
                }
            }

            appendToLine(layout, char_str, tvb_pos - row_offset, bytes_consumed, build_x_pos, LinePart::Ascii);

            // Handle hover outlines for all bytes in the character
            bool is_hovered = false;
            for (int i = 0; i < bytes_consumed; i++) {
                if (isPartOfHoveredUtf8Char(tvb_pos + i) || isPartOfMarkedUtf8Char(tvb_pos + i)) {
                    is_hovered = true;
                    break;
                }
            }

            if (is_hovered) {
                QRect ho_rect = QRect(0, 0, stringWidth(char_str), line_height_);
                ho_rect.moveRight(stringWidth(layout.line));
                layout.hover_outlines.append(ho_rect);
            }

            if (char_str != UTF8_MIDDLE_DOT) {
                if (in_non_printable) {
                    in_non_printable = false;
                    addAsciiFormatRange(layout.fmt_list, np_start, np_len, row_offset, max_tvb_pos, layout.byte_to_char_idx, ModeNonPrintable);
                }
            } else {
                if (!in_non_printable) {
                    in_non_printable = true;
                    np_start = tvb_pos;
                }
                np_len += bytes_consumed;
            }

            tvb_pos += bytes_consumed;
        }

        if (in_non_printable) {
            addAsciiFormatRange(layout.fmt_list, np_start, np_len, row_offset, max_tvb_pos, layout.byte_to_char_idx, ModeNonPrintable);
        }
        addAsciiFormatRange(layout.fmt_list, proto_start_, proto_len_, row_offset, max_tvb_pos, layout.byte_to_char_idx, ModeProtocol);
        if (addAsciiFormatRange(layout.fmt_list, field_start_, field_len_, row_offset, max_tvb_pos, layout.byte_to_char_idx, ModeField)) {
            offset_mode = ModeOffsetField;
        }
        addAsciiFormatRange(layout.fmt_list, field_a_start_, field_a_len_, row_offset, max_tvb_pos, layout.byte_to_char_idx, ModeField);
    }

    // XXX Fields won't be highlighted if neither hex nor ascii are enabled.
    addFormatRange(layout.fmt_list, 0, offsetChars(), offset_mode);

    return layout;
}

// Draw a line of byte view text for a given offset.
// Text highlighting is handled using QTextLayout::FormatRange.
void HexDataSourceView::drawLine(QPainter *painter, const int offset,
        const int row_y) {
    if (data_.isEmpty()) {
        return;
    }

    // Build our pixel to byte offset vector the first time through.
    bool build_x_pos = x_pos_to_column_.empty() ? true : false;

    LineLayout layout = computeLineLayout(offset, build_x_pos);

    if (build_x_pos) {
        x_pos_to_column_ = layout.x_pos_to_column;
    }

    // Adjust hover outlines to row_y and append
    for (const QRect &rect : layout.hover_outlines) {
        QRect adjusted_rect = rect;
        adjusted_rect.moveTop(row_y);
        hover_outlines_.append(adjusted_rect);
    }

    layout_->clearLayout();
    layout_->clearFormats();
    layout_->setText(layout.line);
    layout_->setFormats(layout.fmt_list.toVector());
    layout_->beginLayout();
    QTextLine tl = layout_->createLine();
    tl.setLineWidth(totalPixels());
    tl.setLeadingIncluded(true);
    layout_->endLayout();
    layout_->draw(painter, QPointF(0.0, row_y));
}

bool HexDataSourceView::addFormatRange(QList<QTextLayout::FormatRange> &fmt_list, int start, int length, HighlightMode mode)
{
    if (length < 1)
        return false;

    QTextLayout::FormatRange format_range;
    format_range.start = start;
    format_range.length = length;
    switch (mode) {
    case ModeNormal:
        return false;
    case ModeField:
        format_range.format.setBackground(palette().highlight());
        format_range.format.setForeground(palette().highlightedText());
        break;
    case ModeProtocol:
        format_range.format.setBackground(palette().window());
        format_range.format.setForeground(palette().windowText());
        break;
    case ModeOffsetNormal:
        format_range.format.setForeground(offset_normal_fg_);
        break;
    case ModeOffsetField:
        format_range.format.setForeground(offset_field_fg_);
        break;
    case ModeNonPrintable:
        format_range.format.setForeground(offset_normal_fg_);
        break;
    }
    fmt_list << format_range;
    return true;
}

bool HexDataSourceView::addHexFormatRange(QList<QTextLayout::FormatRange> &fmt_list, int mark_start, int mark_length, int tvb_offset, int max_tvb_pos, HexDataSourceView::HighlightMode mode)
{
    int mark_end = mark_start + mark_length - 1;
    if (mark_start < 0 || mark_length < 1) return false;
    if (mark_start > max_tvb_pos || mark_end < tvb_offset) return false;

    int chars_per_byte;
    switch (recent.gui_bytes_view) {
    case BYTES_HEX:
        chars_per_byte = 2;
        break;
    case BYTES_BITS:
        chars_per_byte = 8;
        break;
    case BYTES_DEC:
    case BYTES_OCT:
        chars_per_byte = 3;
        break;
    default:
        ws_assert_not_reached();
    }
    int chars_plus_pad = chars_per_byte + 1;
    int byte_start = qMax(tvb_offset, mark_start) - tvb_offset;
    int byte_end = qMin(max_tvb_pos, mark_end) - tvb_offset;
    int fmt_start = offsetChars() + 1 // offset + spacing
            + (byte_start / separator_interval_)
            + (byte_start * chars_plus_pad);
    int fmt_length = offsetChars() + 1 // offset + spacing
            + (byte_end / separator_interval_)
            + (byte_end * chars_plus_pad)
            + chars_per_byte
            - fmt_start;
    return addFormatRange(fmt_list, fmt_start, fmt_length, mode);
}

bool HexDataSourceView::addAsciiFormatRange(QList<QTextLayout::FormatRange> &fmt_list, int mark_start, int mark_length, int tvb_offset, int max_tvb_pos, const QVector<int> &byte_to_char_idx, HexDataSourceView::HighlightMode mode)
{
    int mark_end = mark_start + mark_length - 1;
    if (mark_start < 0 || mark_length < 1) return false;
    if (mark_start > max_tvb_pos || mark_end < tvb_offset) return false;

    int byte_start = qMax(tvb_offset, mark_start) - tvb_offset;
    int byte_end = qMin(qMin(max_tvb_pos, mark_end) - tvb_offset, (int)byte_to_char_idx.size() - 1);

    if (byte_start < 0 || byte_end < 0 || byte_start >= byte_to_char_idx.size() || byte_end >= byte_to_char_idx.size())
        return false;

    int fmt_start = byte_to_char_idx[byte_start];
    int fmt_end = byte_to_char_idx[byte_end];

    while (byte_start < byte_end && fmt_start == -1)
        fmt_start = byte_to_char_idx[++byte_start];
    while (byte_end > byte_start && fmt_end == -1)
        fmt_end = byte_to_char_idx[--byte_end];

    if (fmt_start == -1 || fmt_end == -1)
        return false;

    int fmt_length = fmt_end - fmt_start + 1;
    return addFormatRange(fmt_list, fmt_start, fmt_length, mode);
}

void HexDataSourceView::scrollToByte(int byte)
{
    verticalScrollBar()->setValue(byte / row_width_);
}

// Offset character width
int HexDataSourceView::offsetChars(bool include_pad)
{
    int padding = include_pad ? 2 : 0;
    if (! data_.isEmpty() && data_.size() > 0xffff) {
        return 8 + padding;
    }
    return 4 + padding;
}

// Offset pixel width
int HexDataSourceView::offsetPixels()
{
    if (show_offset_) {
        // One pad space before and after
        QString zeroes = QString(offsetChars(), '0');
        return stringWidth(zeroes);
    }
    return 0;
}

// Hex pixel width
int HexDataSourceView::hexPixels()
{
    if (show_hex_) {
        // One pad space before and after
        QString zeroes = QString(DataPrinter::hexChars() + 2, '0');
        return stringWidth(zeroes);
    }
    return 0;
}

int HexDataSourceView::asciiPixels()
{
    if (show_ascii_) {
        // Two pad spaces before, one after
        int ascii_chars = (row_width_ + ((row_width_ - 1) / separator_interval_));
        QString zeroes = QString(ascii_chars + 3, '0');
        return stringWidth(zeroes);
    }
    return 0;
}

int HexDataSourceView::totalPixels()
{
    return offsetPixels() + hexPixels() + asciiPixels();
}

void HexDataSourceView::copyBytes(bool)
{
    QAction* action = qobject_cast<QAction*>(sender());
    if (!action) {
        return;
    }

    int dump_type = action->data().toInt();

    if (dump_type <= DataPrinter::DP_MimeData) {
        DataPrinter printer;
        printer.toClipboard((DataPrinter::DumpType) dump_type, this);
    }
}

// We do chunky (per-character) scrolling because it makes some of the
// math easier. Should we do smooth scrolling?
void HexDataSourceView::updateScrollbars()
{
    const int length = static_cast<int>(data_.size());
    if (length > 0 && line_height_ > 0 && em_width_ > 0) {
        int all_lines_height = length / row_width_ + ((length % row_width_) ? 1 : 0) - viewport()->height() / line_height_;

        verticalScrollBar()->setRange(0, qMax(0, all_lines_height));
        horizontalScrollBar()->setRange(0, qMax(0, int((totalPixels() - viewport()->width()) / em_width_)));
    }
}

int HexDataSourceView::byteOffsetAtPixel(QPoint pos)
{
    int row_offset = (verticalScrollBar()->value() + (pos.y() / line_height_)) * row_width_;
    int x = (horizontalScrollBar()->value() * em_width_) + pos.x();

    // Check if we're in ASCII/text area and UTF-8 mode
    bool use_utf8 = (recent.gui_bytes_encoding == BYTES_ENC_UTF8);
    bool in_ascii_area = show_ascii_ && (x >= offsetPixels() + hexPixels());

    if (use_utf8 && in_ascii_area) {
        // For UTF-8 mode in ASCII area, we need to calculate position dynamically
        // because different rows have different byte-to-pixel mappings
        return byteOffsetAtPixelDynamic(pos, row_offset, x);
    }

    // For hex area or non-UTF8 mode, use the cached mapping
    int col = x_pos_to_column_.value(x, -1);

    if (col < 0) {
        return -1;
    }

    int byte = row_offset + col;
    if (byte >= data_.size()) {
        return -1;
    }
    return byte;
}

void HexDataSourceView::setHexDisplayFormat(QAction *action)
{
    if (!action) {
        return;
    }

    recent.gui_bytes_view = action->data().value<bytes_view_type>();

    emit byteViewSettingsChanged();
}

void HexDataSourceView::setCharacterEncoding(QAction *action)
{
    if (!action) {
        return;
    }

    recent.gui_bytes_encoding = action->data().value<bytes_encoding_type>();

    emit byteViewSettingsChanged();
}
