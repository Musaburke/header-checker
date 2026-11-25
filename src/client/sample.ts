// A made-up phishing email, labelled as such on the page. Every domain uses the reserved
// .example top-level domain (RFC 2606) and every address is from a documentation range (RFC 5737).

export const SAMPLE_HEADERS = `Delivered-To: sam.taylor@inbox.example
Received: by 2002:a05:6a10:8f0e:b0:5c1:3d2:91aa with SMTP id k14csp512338pxv;
        Mon, 23 Nov 2026 08:14:09 -0800 (PST)
Authentication-Results: mx.inbox.example;
       dkim=pass header.i=@mailer-247.example header.s=s1 header.b=Qx3Lp0aB;
       spf=pass (inbox.example: domain of bounce@mailer-247.example designates 203.0.113.45 as permitted sender) smtp.mailfrom=bounce@mailer-247.example;
       dmarc=fail (p=REJECT sp=REJECT dis=QUARANTINE) header.from=northfield-bank.example
Received: from smtp.mailer-247.example (smtp.mailer-247.example. [203.0.113.45])
        by mx.inbox.example with ESMTPS id u9si4410822wrt.512.2026.11.23.08.14.08
        for <sam.taylor@inbox.example>
        (version=TLS1_3 cipher=TLS_AES_256_GCM_SHA384 bits=256/256);
        Mon, 23 Nov 2026 08:14:08 -0800 (PST)
Received: from [198.51.100.23] (unknown [198.51.100.23])
        by smtp.mailer-247.example (Postfix) with ESMTPSA id 4C1F2A0B3E
        for <sam.taylor@inbox.example>; Mon, 23 Nov 2026 16:14:05 +0000 (UTC)
DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d=mailer-247.example; s=s1;
        h=from:to:subject:date:message-id; bh=2jUSOH9NhtVGCQWNr9BrIAPreKQjO6Sn7XIkfJVOzv8=;
        b=Qx3Lp0aBv1Yt
From: "Northfield Bank" <alerts@northfield-bank.example>
Reply-To: verify-team@account-check.example
Return-Path: <bounce@mailer-247.example>
To: sam.taylor@inbox.example
Subject: Unusual sign-in: confirm your account within 24 hours
Date: Mon, 23 Nov 2026 16:14:02 +0000
Message-ID: <20261123161402.4C1F2A0B3E@smtp.mailer-247.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8
`;
