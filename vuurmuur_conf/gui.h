/***************************************************************************
 *   Copyright (C) 2003-2019 by Victor Julien                              *
 *   victor@vuurmuur.org                                                   *
 *                                                                         *
 *   This program is free software; you can redistribute it and/or modify  *
 *   it under the terms of the GNU General Public License as published by  *
 *   the Free Software Foundation; either version 2 of the License, or     *
 *   (at your option) any later version.                                   *
 *                                                                         *
 *   This program is distributed in the hope that it will be useful,       *
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of        *
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the         *
 *   GNU General Public License for more details.                          *
 *                                                                         *
 *   You should have received a copy of the GNU General Public License     *
 *   along with this program; if not, write to the                         *
 *   Free Software Foundation, Inc.,                                       *
 *   59 Temple Place - Suite 330, Boston, MA  02111-1307, USA.             *
 ***************************************************************************/

#ifndef VRMR_GUI_H
#define VRMR_GUI_H

#include <stdbool.h>

/* menu wrapper */
struct vrmr_gui_menu {
    MENU *m;
    ITEM **i;
    unsigned int nitems;

    bool use_namelist;
    struct vrmr_list name;
    void (*free_name)(void *ptr);

    bool use_desclist;
    struct vrmr_list desc;
    void (*free_desc)(void *ptr);

    unsigned int cur_item;

    chtype fg, bg;

    int h,      /* height */
            w,  /* width */
            y,  /*  y start relative
                    to win */
            x;  /*  x start relative
                    to win */
    WINDOW *dw; /* used by derwin */
};

/** form field types */
enum vrmr_gui_form_field_types
{
    VRMR_GUI_FORM_FIELD_TYPE_LABEL,
    VRMR_GUI_FORM_FIELD_TYPE_TEXT,
    VRMR_GUI_FORM_FIELD_TYPE_CHECKBOX,
};

/** storage for form field registration */
struct vrmr_gui_form_field {
    enum vrmr_gui_form_field_types type;
    chtype cp;
    int h, w, toprow, leftcol;
    const char *name;
    union {
        const char *value_str;
        bool value_bool;
    } v;
};

/* form wrapper */
struct vrmr_gui_form {
    FORM *f;
    FIELD **fields;
    FIELD *cur, *prev;
    unsigned int nfields;
    unsigned int cur_field;

    chtype fg, bg;

    int h,      /* height */
            w,  /* width */
            y,  /*  y start relative
                    to win */
            x;  /*  x start relative
                    to win */
    WINDOW *dw; /* used by derwin */

    int (*save)(void *ctx, char *name, char *value);
    void *save_ctx;

    struct vrmr_list list; /**< list of vrmr_gui_form_field's, filled
                            *   during setup of a form. */
};

/* window/panel wrapper */
struct vrmr_gui_win {

    WINDOW *w;
    PANEL *p;

    int height, width;

    int y, x;
};

int vrmr_gui_win_get_offset(
        int yj, int xj, int h, int w, int yo, int xo, int *y, int *x);
struct vrmr_gui_win *vrmr_gui_win_new(int h, int w, int y, int x, chtype cp);
void vrmr_gui_win_delete(struct vrmr_gui_win *win);
int vrmr_gui_win_set_title(struct vrmr_gui_win *win, const char *title);

struct vrmr_gui_menu *vrmr_gui_menu_new(
        int h, int w, int y, int x, unsigned int n, chtype bg, chtype fg);
void vrmr_gui_menu_delete(struct vrmr_gui_menu *menu);
void vrmr_gui_menu_setup_name_list(struct vrmr_gui_menu *menu);
void vrmr_gui_menu_setup_desc_list(struct vrmr_gui_menu *menu);
void vrmr_gui_menu_set_name_free_func(
        struct vrmr_gui_menu *menu, void (*free_func)(void *ptr));
void vrmr_gui_menu_set_desc_free_func(
        struct vrmr_gui_menu *menu, void (*free_func)(void *ptr));
int vrmr_gui_menu_add_item(
        struct vrmr_gui_menu *menu, const char *name, const char *desc);
int vrmr_gui_menu_add_sep_item(struct vrmr_gui_menu *menu, const char *desc);
void vrmr_gui_menu_connect_to_win(
        struct vrmr_gui_menu *menu, struct vrmr_gui_win *win);
bool vrmr_gui_menu_default_navigation(struct vrmr_gui_menu *menu, int key);
void vrmr_gui_menu_post(struct vrmr_gui_menu *menu);
void vrmr_gui_menu_unpost(struct vrmr_gui_menu *menu);

struct vrmr_gui_form *vrmr_gui_form_new(
        int h, int w, int y, int x, chtype bg, chtype fg);
void vrmr_gui_form_delete(struct vrmr_gui_form *form);
void vrmr_gui_form_post(struct vrmr_gui_form *form);
void vrmr_gui_form_unpost(struct vrmr_gui_form *form);
void vrmr_gui_form_add_text_field(struct vrmr_gui_form *form, int height,
        int width, int toprow, int leftcol, chtype cp, const char *name,
        const char *value);
void vrmr_gui_form_add_label_field(struct vrmr_gui_form *form, int height,
        int width, int toprow, int leftcol, chtype cp, const char *value);
void vrmr_gui_form_add_checkbox_field(struct vrmr_gui_form *form, int toprow,
        int leftcol, chtype cp, const char *name, bool enabled);
void vrmr_gui_form_connect_to_win(
        struct vrmr_gui_form *form, struct vrmr_gui_win *win);
bool vrmr_gui_form_default_navigation(struct vrmr_gui_form *form, int key);
int vrmr_gui_form_check_ok_cancel(struct vrmr_gui_form *form, int key);
void vrmr_gui_form_draw_marker(
        struct vrmr_gui_win *win, struct vrmr_gui_form *form);
void vrmr_gui_form_set_save_func(struct vrmr_gui_form *form,
        int (*save)(void *ctx, char *name, char *value), void *ctx);

#endif /* VRMR_GUI_H */
