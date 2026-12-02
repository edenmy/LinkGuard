package com.linkguard.app.ui

import com.linkguard.app.core.Reason

/** Hebrew UI text. */
object T {
    fun reason(r: Reason): String = when (r) {
        Reason.USERINFO_IN_URL -> "הכתובת מכילה @ – מה שלפני הסימן הוא הסוואה, האתר האמיתי הוא מה שאחריו"
        Reason.PUBLIC_IP_HOST -> "הקישור מוביל לכתובת IP ולא לשם אתר"
        Reason.MIXED_SCRIPTS -> "שם האתר מערבב אותיות מכמה שפות (למשל a לטינית ו־а קירילית) – תעלול התחזות נפוץ"
        Reason.NON_LATIN_LOOKALIKE -> "שם האתר כתוב באותיות שנראות לטיניות אבל אינן"
        Reason.PUNYCODE -> "שם האתר מכיל תווים מיוחדים (punycode)"
        Reason.BRAND_IMPERSONATION -> "שם של מותג מוכר מופיע בכתובת, אבל האתר לא שייך למותג"
        Reason.DANGEROUS_DOWNLOAD_APK -> "הקישור מוריד קובץ התקנה לאנדרואיד (APK) – דרך נפוצה להפצת נוזקות"
        Reason.DANGEROUS_DOWNLOAD -> "הקישור מוריד קובץ הרצה"
        Reason.DEEP_SUBDOMAINS -> "לכתובת יש הרבה תתי־דומיינים"
        Reason.NON_STANDARD_PORT -> "הקישור משתמש בפורט לא רגיל"
        Reason.LONG_HOST -> "שם אתר ארוך במיוחד"
        Reason.ABUSED_TLD -> "סיומת דומיין שנפוצה באתרי הונאה"
        Reason.PHISHING_KEYWORDS -> "מילים כמו login / verify / secure בשם האתר"
        Reason.URL_SHORTENER -> "קישור מקוצר – היעד האמיתי מוסתר"
    }
}
