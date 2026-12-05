//! The warning-sign rules, kept as data.
//!
//! Each rule has an ID, a weight (1 to 3), patterns, a title and plain-language text.
//! Patterns are case-insensitive. SCM009, SCM010 and SCM012 have no patterns: the engine
//! parses links and headers for them.

pub struct Rule {
    pub id: &'static str,
    pub weight: u32,
    pub title: &'static str,
    pub why: &'static str,
    pub more: &'static str,
    pub patterns: &'static [&'static str],
    /// The rule fires only if one of these rules also fired.
    pub needs: &'static [&'static str],
}

pub static RULES: [Rule; 14] = [
    Rule {
        id: "SCM001",
        weight: 2,
        title: "Rushes you to act",
        why: "The message tries to make you hurry. Scammers do this so you do not stop to think. \
              Real offices give you time to check.",
        more: "Scammers set short deadlines so you will not ask a family member or call the real \
               office. A real bank or agency does not mind if you take time to check. Stop, breathe, \
               and talk to someone you trust before you do anything.",
        patterns: &[
            r"\bact now\b",
            r"\bimmediately\b",
            r"\bwithin (?:the next )?\d+ (?:hours?|minutes?)\b",
            r"\blast chance\b",
            r"\bfinal notice\b",
            r"\burgent(?:ly)?\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM002",
        weight: 3,
        title: "Makes a threat",
        why: "The message scares you with arrest, a lawsuit, or a locked account. \
              Fear is a tool scammers use to make you obey.",
        more: "Real police and courts do not threaten arrest by text or phone call to get money. \
               A locked or closed account is also a common scare. Do not answer the threat. \
               Contact the real organization with a number you already trust.",
        patterns: &[
            r"\barrest(?:ed)?\b",
            r"\blawsuit\b",
            r"\blegal action\b",
            r"\b(?:account|card|access)\b[^.\n]{0,40}\b(?:suspended|locked|closed)\b",
            r"\bdeport(?:ed|ation)?\b",
            r"\bwarrants?\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM003",
        weight: 3,
        title: "Asks for an odd way to pay",
        why: "The message names a payment method that is hard to undo, such as gift cards, \
              a wire, or crypto. Scammers like these because the money is hard to get back.",
        more: "Gift cards, prepaid cards, wire transfers, crypto, payment apps, and cash by courier \
               are hard to trace and hard to reverse. Real offices do not demand them. \
               If someone tells you to pay this way, stop.",
        patterns: &[
            r"\bgift ?cards?\b",
            r"\bprepaid (?:debit |credit )?cards?\b",
            r"\bwire (?:transfer|the money|money)\b",
            r"\bcrypto(?:currency)?\b",
            r"\bbitcoin\b",
            r"\b(?:payment|send[- ]money) apps?\b",
            r"\bcourier\b[^.\n]{0,60}\bcash\b",
            r"\bcash\b[^.\n]{0,60}\bcourier\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM004",
        weight: 3,
        title: "Asks for a secret",
        why: "The message asks for a password, PIN, code, or ID number. \
              A real company does not ask you to send these.",
        more: "Passwords, PINs, one-time codes, and Social Security numbers open your accounts. \
               A one-time code sent to you is for you alone. Never read it to a caller \
               or send it in a reply.",
        patterns: &[
            r"\bpasswords?\b",
            r"\b(?:your|the|a) pin\b",
            r"\bpin (?:number|code)\b",
            r"\b(?:one[- ]time|verification|security|confirmation) (?:pass)?codes?\b",
            r"\bsocial security (?:number|no)\b",
            r"\bssn\b",
            r"\b(?:full |entire )?card number\b",
            r"\bbank (?:login|log-in|details|account (?:number|login))\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM005",
        weight: 3,
        title: "Asks for remote access to your device",
        why: "The message asks you to install a program or let someone connect to your computer. \
              This lets a stranger see and control your device.",
        more: "Scammers who get remote access can see your bank pages and your files. \
               Do not install software or share your screen because a message or caller asks. \
               If you did, turn off the device's network and call your bank.",
        patterns: &[
            r"\binstall\b[^.\n]{0,40}\b(?:software|apps?|program|application|tool)\b",
            r"\bremote (?:access|desktop|support|control)\b",
            r"\bshare your screen\b",
            r"\b(?:let|allow) (?:me|us|him|her|them) (?:to )?connect\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM006",
        weight: 2,
        title: "Asks you to keep it secret",
        why: "The message tells you not to talk to anyone. \
              Scammers want you alone so no one can warn you.",
        more: "A request for secrecy keeps family, friends, and your bank from stopping the scam. \
               Real emergencies can be shared with people you trust. \
               Tell someone about the message.",
        patterns: &[
            r"\b(?:do not|don['’]?t) (?:tell|share (?:this )?with) (?:anyone|anybody|your (?:family|bank))\b",
            r"\bbetween us\b",
            r"\bkeep (?:this|it) (?:a )?(?:secret|quiet|confidential)\b",
            r"\b(?:do not|don['’]?t) (?:call|contact|talk to) (?:the |your )?(?:bank|police)\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM007",
        weight: 2,
        title: "Offers something too good to be true",
        why: "The message offers a prize, a refund, or easy money. \
              Real prizes do not ask you to pay first.",
        more: "Scammers promise prizes, lotteries, inheritances, or big returns to get your money \
               or your data. If you did not enter a contest, you did not win. \
               Any fee to collect a prize is a warning sign.",
        patterns: &[
            r"\bprizes?\b",
            r"\blottery\b",
            r"\byou(?:['’]ve| have)? won\b",
            r"\binheritance\b",
            r"\bunclaimed (?:funds|money|property)\b",
            r"\bguaranteed (?:returns?|profits?)\b",
            r"\brefund\b[^.\n]{0,40}\b(?:owed|due|waiting|pending|approved)\b",
            r"\b(?:easy|simple|fast)\b[^.\n]{0,30}\b(?:money|income|cash)\b",
            r"\bearn \$?\d[\d,]*(?:\.\d+)? ?(?:a|per|every|each) (?:day|week|hour)\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM008",
        weight: 1,
        title: "Claims to be an authority or a family member",
        why: "The message names an agency, a bank, or a relative in need, and it also hurries \
              you, threatens you, or asks for odd payment.",
        more: "Scammers pretend to be a tax office, a bank, tech support, or your grandchild. \
               This sign only counts when the message also hurries you, threatens you, \
               or asks for an odd payment. Call the real organization or person on a number you know.",
        patterns: &[
            r"\bgovernment (?:agency|office|department)\b",
            r"\b(?:tax office|revenue service|internal revenue|irs)\b",
            r"\bsocial security administration\b",
            r"\bbank\b",
            r"\bdelivery (?:service|company)\b",
            r"\btech(?:nical)? support\b",
            r"\byour (?:grandchild|grandson|granddaughter)\b",
        ],
        needs: &["SCM001", "SCM002", "SCM003"],
    },
    Rule {
        id: "SCM009",
        weight: 2,
        title: "Has a link that looks odd",
        why: "A link in the message looks wrong. It may use numbers, a lookalike spelling, \
              or a short form that hides where it goes. Do not click it.",
        more: "The tool looks at the link's host name only. It flags a number host, \
               a host with xn--, many dots, many hyphens, a digit hidden between letters \
               (like a zero in place of an o), a user name before an @, or a short link. \
               It never opens the link.",
        patterns: &[],
        needs: &[],
    },
    Rule {
        id: "SCM010",
        weight: 2,
        title: "Link text and link target do not match",
        why: "The words you see in a link name one site, but the link goes to another site.",
        more: "In an email, the visible words of a link can say one thing while the link \
               goes somewhere else. This sign needs a raw email with link markup. \
               Type the real site into your browser yourself.",
        patterns: &[],
        needs: &[],
    },
    Rule {
        id: "SCM011",
        weight: 1,
        title: "Asks you to call or text a number in the message",
        why: "The message tells you to call or text a phone number it gives. \
              Use a number from your card, your bill, or the official site instead.",
        more: "A number in the message may reach the scammer, not the real office. \
               Look up the real number on your card, your bill, or the official site. \
               Then call that number.",
        patterns: &[
            r"\b(?:call|text|dial|phone|contact|ring)\b[^\n]{0,40}?(?<!\d)(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\d{3}[\s.-])?\d{3}[\s.-]\d{4}(?!\d)",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM012",
        weight: 2,
        title: "Sender and reply address do not match",
        why: "The email comes from one address, but replies go to a different address.",
        more: "In a raw email, the From address and the Reply-To address are on different sites, \
               or the sender name shows one address while the real address is on another site. \
               This sign needs the header lines at the top of the email.",
        patterns: &[],
        needs: &[],
    },
    Rule {
        id: "SCM013",
        weight: 2,
        title: "Names a risky attachment",
        why: "The message names a file type that can run programs, or a file with two endings \
              like .pdf.exe.",
        more: "Files ending in .exe, .scr, .js, .zip, or .iso can run code or hide it. \
               A double ending such as .pdf.exe tries to look like a document. \
               Do not open it. The tool only reads the file name in the text.",
        patterns: &[
            r"[\w()-]{1,60}\.(?:exe|scr|js|zip|iso)\b",
            r"[\w()-]{1,60}\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|rtf)\.(?:exe|scr|js|bat|cmd|com|vbs|zip|iso|msi|lnk)\b",
        ],
        needs: &[],
    },
    Rule {
        id: "SCM014",
        weight: 1,
        title: "Uses a generic greeting",
        why: "The message does not use your name. It says things like \"dear customer\". \
              Real companies you deal with often use your name.",
        more: "Mass messages often start with a generic greeting because the sender does not \
               know who you are. This sign is weak by itself. Look at the other signs too.",
        patterns: &[
            r"\bdear (?:valued )?(?:customer|user|client|member|account holder)\b",
            r"\bdear sir(?: or |/| and )madam\b",
            r"\bvalued member\b",
        ],
        needs: &[],
    },
];

/// Find a rule by its exact ID (for example "SCM003").
pub fn by_id(id: &str) -> Option<&'static Rule> {
    RULES.iter().find(|r| r.id == id)
}
