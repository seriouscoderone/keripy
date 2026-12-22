# -*- encoding: utf-8 -*-
"""
tests.vdr.eventing module

"""
import pytest

from keri.app import openKS
from keri.core import (Signer, Diger, SerderKERI, SealEvent,
                       Prefixer, Seqner, Diger, MtrDex)
from keri.db import openDB, snKey, dgKey
from keri import (Ilks, TraitDex, MissingAnchorError, ValidationError,
                  MissingWitnessSignatureError, LikelyDuplicitousError,
                  Vrsn_1_0, Kinds)
from keri.vdr import (openReger, incept, rotate,
                      issue, revoke, backerIssue,
                      backerRevoke, Tever, Tevery,
                      isEdgeGroup, walkEdgeSection, edgesOf, MaxEdgeGroupDepth)

from tests.vdr import buildHab



def test_incept(mockCoringRandomNonce):
    """
    Test incept utility function
    """

    pre = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM"
    bak1 = "EAvR3p8V95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc"
    bak2 = "DBEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU"
    bak3 = "DCxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"

    # no backers, allowed to add later
    serder = incept(pre, baks=[], code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON0000fb_","t":"vcp","d":"EE7_RC-GkGy_N_IbOjFHLhqDekFNeSxygvIZ'
                          b'JBf1SPbA","i":"EE7_RC-GkGy_N_IbOjFHLhqDekFNeSxygvIZJBf1SPbA","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":[],"bt":"0","b":[],"n":"0AA'
                          b'UiJMii_rPXXCiLTEEaDT7"}')

    # no backers allowed
    serder = incept(pre, baks=[], cnfg=[TraitDex.NoBackers], code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON0000ff_","t":"vcp","d":"EM2g-TbMWL98wHMiY7fs1eBRE0uVNL21xnwa'
                          b'ys_i9K1Q","i":"EM2g-TbMWL98wHMiY7fs1eBRE0uVNL21xnways_i9K1Q","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":["NB"],"bt":"0","b":[],"n":'
                          b'"0AAUiJMii_rPXXCiLTEEaDT7"}')

    # no backers allows, one attempted
    with pytest.raises(ValueError):
        incept(pre, cnfg=[TraitDex.NoBackers],
                        baks=[bak1], version=Vrsn_1_0, kind=Kinds.json)

    # with backer dupes
    with pytest.raises(ValueError):
        incept(pre, cnfg=[],
                        baks=[bak1, bak1, bak2], version=Vrsn_1_0, kind=Kinds.json)

    # with oob toad
    with pytest.raises(ValueError):
        incept(pre, cnfg=[], toad=4,
                        baks=[bak1, bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)

    # with oob toad
    with pytest.raises(ValueError):
        incept(pre, cnfg=[], toad=1,
                        baks=[], version=Vrsn_1_0, kind=Kinds.json)

    # one backer
    serder = incept(pre,
                             baks=[bak1],
                             code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000129_","t":"vcp","d":"EP_pM8RMJ2K25lepbhe5vYJnxYf4OrebU_eg'
                          b'8uYupLCq","i":"EP_pM8RMJ2K25lepbhe5vYJnxYf4OrebU_eg8uYupLCq","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":[],"bt":"1","b":["EAvR3p8V9'
                          b'5W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc"],"n":"0AAUiJMii_rPXXCiLTEEaDT7"}')

    # 3 backers
    serder = incept(pre,
                             baks=[bak1, bak2, bak3],
                             code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000187_","t":"vcp","d":"EI7cIxSfVdi8WhU3dj-laWIkNI1a-7MS6F-5'
                          b'Ss758cv9","i":"EI7cIxSfVdi8WhU3dj-laWIkNI1a-7MS6F-5Ss758cv9","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":[],"bt":"3","b":["EAvR3p8V9'
                          b'5W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc","DBEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBA'
                          b'vN9XNU","DCxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"],"n":"0AAUiJMii_rPXXC'
                          b'iLTEEaDT7"}')

    # one backer, with threshold
    serder = incept(pre,
                             toad=1,
                             baks=[bak1],
                             code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000129_","t":"vcp","d":"EP_pM8RMJ2K25lepbhe5vYJnxYf4OrebU_eg'
                          b'8uYupLCq","i":"EP_pM8RMJ2K25lepbhe5vYJnxYf4OrebU_eg8uYupLCq","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":[],"bt":"1","b":["EAvR3p8V9'
                          b'5W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc"],"n":"0AAUiJMii_rPXXCiLTEEaDT7"}')

    # 3 backers, with threshold
    serder = incept(pre,
                             toad=2,
                             baks=[bak1, bak2, bak3],
                             code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000187_","t":"vcp","d":"EDnhbkM1_hVVC_df54giqQ0qq6722QCXM9BE'
                          b'AK-GFqiF","i":"EDnhbkM1_hVVC_df54giqQ0qq6722QCXM9BEAK-GFqiF","ii":"DAtNTPnDF'
                          b'BnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","c":[],"bt":"2","b":["EAvR3p8V9'
                          b'5W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc","DBEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBA'
                          b'vN9XNU","DCxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"],"n":"0AAUiJMii_rPXXC'
                          b'iLTEEaDT7"}')

    """ End Test """


def test_rotate():
    """
    Test rotate functionality

    """
    dig = "EA2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg"
    bak1 = "EBvR3p8V95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc"
    bak2 = "DAEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU"
    bak3 = "DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    baks=[], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON0000dd_","t":"vrt","d":"EF_SBZzjflcJaTTTdRTfY-JLfaqOHJpa7EMO'
                          b'xqFwWXff","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                          b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"1","bt":"0","br":[],"ba":[]}')

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=3,
                    baks=[bak1], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON0000dd_","t":"vrt","d":"EGsKu5qY-uuI9WucRkI__NvcuSKfe6R6bSvz'
                          b'G2i_hq04","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                          b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"3","bt":"1","br":[],"ba":[]}')


    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    baks=[bak1, bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON0000dd_","t":"vrt","d":"EKyZjgvjCihaqOqb58URdrrrHXKAavlV3N7U'
                          b'9WAneTK6","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                          b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"3","br":[],"ba":[]}')

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    baks=[bak1, bak2, bak3],
                    cuts=[bak2], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON00010b_","t":"vrt","d":"EKI7bCJ3DHxpxidDAhRBrMVI_te-JqEN55ln'
                        b'HMz-8JXg","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                        b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"2","br":["DAEpNJeSJjxo6oAx'
                        b'kNE8eCOJg2HRPstqkeHWBAvN9XNU"],"ba":[]}')

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    baks=[bak1, bak2, bak3],
                    cuts=[bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON00013a_","t":"vrt","d":"EG30uAZOrLHjfscyFGeay1cUt_Clnq4xXo59'
                    b'MTKyM2JM","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                    b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"1","br":["DAEpNJeSJjxo6oAx'
                    b'kNE8eCOJg2HRPstqkeHWBAvN9XNU","DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"'
                    b'],"ba":[]}')


    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    baks=[bak1, bak2, bak3],
                    cuts=[bak1, bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000169_","t":"vrt","d":"EBoHO7SMctYvqVFhnwtWASPf3t9KAsn5WbpG'
                    b'1Ew9RURO","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                    b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"0","br":["EBvR3p8V95W8J7Ui'
                    b'4-mEzZ79S-A1esAnJo1Kmzq80Jkc","DAEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU"'
                    b',"DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"],"ba":[]}')

    # invalid cut
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=4,
               baks=[bak1, bak3],
               cuts=[bak2], version=Vrsn_1_0, kind=Kinds.json)

    # invalid cut
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=4,
               baks=[bak1, bak3],
               cuts=[bak2], version=Vrsn_1_0, kind=Kinds.json)

    # invalid toad
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=4,
               toad=2,
               baks=[bak1, bak3],
               cuts=[bak3], version=Vrsn_1_0, kind=Kinds.json)

    # invalid sn
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=0,
               baks=[], version=Vrsn_1_0, kind=Kinds.json)

    # adds
    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    adds=[bak1],
                    baks=[bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON00010b_","t":"vrt","d":"EBGnLp2Dlt-57wU6fT9mS9Xwkcirvrw7ySr1'
                        b'-aoP27bi","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                        b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"3","br":[],"ba":["EBvR3p8V'
                        b'95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc"]}')

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    toad=2,
                    adds=[bak1, bak2, bak3],
                    baks=[], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000169_","t":"vrt","d":"EMpFiUdRTiJ7lrpNCs8mkBQzRieTW2PwYrpY'
                    b'mK4ri256","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                    b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"2","br":[],"ba":["EBvR3p8V'
                    b'95W8J7Ui4-mEzZ79S-A1esAnJo1Kmzq80Jkc","DAEpNJeSJjxo6oAxkNE8eCOJg2HRPstqkeHWB'
                    b'AvN9XNU","DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJDpC0nQXw"]}')

    serder = rotate(dig=dig,
                    regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
                    sn=4,
                    toad=3,
                    adds=[bak2, bak3],
                    baks=[bak1], version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON00013a_","t":"vrt","d":"EDkaxfBYXFe2gBpOdTcTqlGn37vZUMtui212'
                        b'vcMBQQIJ","i":"EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EA2L3ycqK9'
                        b'645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","s":"4","bt":"3","br":[],"ba":["DAEpNJeS'
                        b'Jjxo6oAxkNE8eCOJg2HRPstqkeHWBAvN9XNU","DBxo-P4W_Z0xXTfoA3_4DMPn7oi0mLCElOWJD'
                        b'pC0nQXw"]}')

    # invalid dupe add
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=4,
               baks=[bak2, bak3],
               adds=[bak2], version=Vrsn_1_0, kind=Kinds.json)

    # invalid dupe add
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=4,
               baks=[bak3],
               cuts=[bak2, bak3], version=Vrsn_1_0, kind=Kinds.json)

    # invalid toad
    with pytest.raises(ValueError):
        rotate(dig=dig,
               regk="EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw",
               sn=5,
               toad=3,
               adds=[bak2, bak3],
               baks=[], version=Vrsn_1_0, kind=Kinds.json)

    """ End Test """


def test_simple_issue_revoke(mockHelpingNowUTC):

    vcdig = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM"
    regk = "EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw"
    dig = "EB2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg"

    serder = issue(vcdig=vcdig, regk=regk, version=Vrsn_1_0, kind=Kinds.json)

    assert serder.raw == (b'{"v":"KERI10JSON0000ed_","t":"iss","d":"EELqqdELW6CUVWfmsbt5sxfQfEOykyOWdUV1'
                    b'2biBR4TH","i":"DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"0","ri":"E'
                    b'E3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","dt":"2021-01-01T00:00:00.00000'
                    b'0+00:00"}')

    serder = revoke(vcdig=vcdig, regk=regk, dig=dig, version=Vrsn_1_0, kind=Kinds.json)

    assert serder.raw == (b'{"v":"KERI10JSON000120_","t":"rev","d":"EGtAthwVjf0O9qsSz0HR-C63DSEBhn3kRoxv'
                    b'muRFECOQ","i":"DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"1","ri":"E'
                    b'E3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","p":"EB2L3ycqK9645aEeQKP941xojS'
                    b'iuiHsw4Y6yTW-PmsBg","dt":"2021-01-01T00:00:00.000000+00:00"}')

    """ End Test """


def test_backer_issue_revoke(mockHelpingNowUTC):

    vcdig = "DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM"
    regk = "EE3Xv6CWwEMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw"
    sn = 3
    regd = "EBpq06UecHwzy-K9FpNoRxCJp2wIGM9u2Edk-PLMZ1H4"
    dig = "EC2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg"

    serder = backerIssue(vcdig=vcdig, regk=regk, regsn=sn, regd=regd, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000162_","t":"bis","d":"EK9X5Ih5z68pKA-dHMuEZXt_2avkzM8i1_gD'
                          b'KlFBGDM7","i":"DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","ii":"EE3Xv6CWw'
                          b'EMpW-99rhPD9IHFCR2LN5ienLVI8yG5faBw","s":"0","ra":{"i":"EE3Xv6CWwEMpW-99rhPD'
                          b'9IHFCR2LN5ienLVI8yG5faBw","s":"3","d":"EBpq06UecHwzy-K9FpNoRxCJp2wIGM9u2Edk-'
                          b'PLMZ1H4"},"dt":"2021-01-01T00:00:00.000000+00:00"}')


    serder = backerRevoke(vcdig=vcdig, regk=regk, regsn=sn, regd=regd, dig=dig, version=Vrsn_1_0, kind=Kinds.json)
    assert serder.raw == (b'{"v":"KERI10JSON000161_","t":"brv","d":"EMBHVoEIM4GfoLtelLD6erwNLyO39PUyEAcC'
                          b'-N77OGoq","i":"DAtNTPnDFBnmlO6J44LXCrzZTAmpe-82b7BmQGtL4QhM","s":"1","p":"EC'
                          b'2L3ycqK9645aEeQKP941xojSiuiHsw4Y6yTW-PmsBg","ra":{"i":"EE3Xv6CWwEMpW-99rhPD9'
                          b'IHFCR2LN5ienLVI8yG5faBw","s":"3","d":"EBpq06UecHwzy-K9FpNoRxCJp2wIGM9u2Edk-P'
                          b'LMZ1H4"},"dt":"2021-01-01T00:00:00.000000+00:00"}')

    """ End Test """





def test_tever_escrow(mockCoringRandomNonce):
    with pytest.raises(ValueError):
        Tever()

    # registry with no backers, invalid anchor
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        vcp = incept(hab.pre,
                              baks=[],
                              toad=0,
                              cnfg=[],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre
        assert regk == 'EEu4cX0EqO9mTqsNgxDgCT9lJbj9qmuPvD7BwNUl6wms'
        assert vcp.said == vcp.pre
        assert vcp.ked["ii"] == hab.pre

        # anchor to nothing, exception expected
        seqner = Seqner(sn=4)

        # invalid seal sn
        with pytest.raises(ValidationError):
            Tever(serder=vcp, seqner=seqner, saider=None, db=db, reger=reg)

    # registry with no backers
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        vcp = incept(hab.pre,
                              baks=[],
                              toad=0,
                              cnfg=[],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        # anchoring event not in db, exception and escrow
        seqner = Seqner(sn=1)

        with pytest.raises(MissingAnchorError):
            Tever(serder=vcp, seqner=seqner, db=db, reger=reg)

        dgkey = dgKey(pre=regk, dig=vcp.said)
        vcp = reg.tvts.get(keys=dgkey)
        assert vcp.encode("utf-8") == (b'{"v":"KERI10JSON0000fb_","t":"vcp","d":"EEu4cX0EqO9mTqsNgxDgCT9lJbj9qmuPvD7B'
                              b'wNUl6wms","i":"EEu4cX0EqO9mTqsNgxDgCT9lJbj9qmuPvD7BwNUl6wms","ii":"EPst_DQ1d'
                              b'8VCMGHB475dgKWCxO3qX4HlvW_4_lsrVZ9Q","s":"0","c":[],"bt":"0","b":[],"n":"0AA'
                              b'UiJMii_rPXXCiLTEEaDT7"}')

        dig = reg.taes.get(keys=regk, on=0)
        dig = dig[0].encode("utf-8")
        assert bytes(dig) == b'EEu4cX0EqO9mTqsNgxDgCT9lJbj9qmuPvD7BwNUl6wms'

    # registry with backers, no signatures.  should escrow
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        vcp = incept(hab.pre,
                              baks=["BAOcciw30IVQsaenKXpiyMVrjtPDW3KeD_6KFnSfoaqI"],
                              toad=1,
                              cnfg=[],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        # successfully anchor to a rotation event
        rseal = SealEvent(regk, vcp.ked["s"], vcp.said)

        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)

        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        rdiger = Diger(qb64=rotser.said)

        with pytest.raises(MissingWitnessSignatureError):
            Tever(serder=vcp, seqner=seqner, saider=rdiger, db=db, reger=reg)

        dgkey = dgKey(pre=regk, dig=vcp.said)
        vcp = reg.tvts.get(keys=dgkey)
        assert vcp.encode("utf-8") == (b'{"v":"KERI10JSON000129_","t":"vcp","d":"EBkUjPBzZuFeSTP-Quuz0Exr6jdUNd8VDa5h'
                              b'oNvnS1Jo","i":"EBkUjPBzZuFeSTP-Quuz0Exr6jdUNd8VDa5hoNvnS1Jo","ii":"EPst_DQ1d'
                              b'8VCMGHB475dgKWCxO3qX4HlvW_4_lsrVZ9Q","s":"0","c":[],"bt":"1","b":["BAOcciw30'
                              b'IVQsaenKXpiyMVrjtPDW3KeD_6KFnSfoaqI"],"n":"0AAUiJMii_rPXXCiLTEEaDT7"}')

        number, diger = reg.ancs.get(keys=dgkey)
        assert number.num == seqner.sn
        assert diger.qb64 == rdiger.qb64
        assert reg.tels.get(keys=regk, on=0) is None
        dig = reg.twes.get(keys=regk, on=0)
        dig = dig[0].encode("utf-8")
        assert bytes(dig) ==b'EBkUjPBzZuFeSTP-Quuz0Exr6jdUNd8VDa5hoNvnS1Jo'


def test_tever_no_backers(mockHelpingNowUTC, mockCoringRandomNonce):
    # registry with no backers
    # registry with backer and receipt
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)

        vcp = incept(hab.pre,
                              baks=[],
                              toad=0,
                              cnfg=["NB"],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        # successfully anchor to a rotation event
        rseal = SealEvent(i=regk, s=vcp.ked["s"], d=vcp.said)

        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)

        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        rdiger = Diger(qb64=rotser.said)

        tev = Tever(serder=vcp, seqner=seqner, saider=rdiger, db=db, reger=reg)

        assert tev.prefixer.qb64 == vcp.pre
        assert tev.sn == 0

        dgkey = dgKey(pre=regk, dig=vcp.said)
        assert reg.tvts.get(keys=dgkey).encode("utf-8") == (
            b'{"v":"KERI10JSON0000ff_","t":"vcp","d":"EKWuqbpBPglFWnzZuD3f_DTCLwYd4ub1bWUZ'
            b'XdRB2g6C","i":"EKWuqbpBPglFWnzZuD3f_DTCLwYd4ub1bWUZXdRB2g6C","ii":"EPst_DQ1d'
            b'8VCMGHB475dgKWCxO3qX4HlvW_4_lsrVZ9Q","s":"0","c":["NB"],"bt":"0","b":[],"n":'
            b'"0AAUiJMii_rPXXCiLTEEaDT7"}')


        number, diger = reg.ancs.get(keys=dgkey)
        assert number.num == seqner.sn
        assert diger.qb64 == rdiger.qb64
        assert reg.tels.get(keys=regk, on=0).encode("utf-8") == b'EKWuqbpBPglFWnzZuD3f_DTCLwYd4ub1bWUZXdRB2g6C'
        assert reg.tibs.get(keys=(regk, vcp.said)) == []
        assert reg.twes.get(keys=regk, on=0) == []

        # try to rotate a backerless registry
        vrt = rotate(regk, dig=vcp.said, version=Vrsn_1_0, kind=Kinds.json)
        rseal = SealEvent(regk, vrt.ked["s"], vrt.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        # should raise validation err because rotation is not supported
        with pytest.raises(ValidationError):
            tev.update(serder=vrt, seqner=seqner, saider=diger)

        vcdig = b'EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU'

        iss = issue(vcdig=vcdig.decode("utf-8"), regk=regk, version=Vrsn_1_0, kind=Kinds.json)

        # successfully anchor to a rotation event
        rseal = SealEvent(iss.ked["i"], iss.ked["s"], iss.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        rdiger = Diger(qb64=rotser.said)

        tev.update(iss, seqner=seqner, saider=rdiger)

        vci = vcdig
        dgkey = dgKey(pre=vci, dig=iss.said)
        assert reg.tvts.get(keys=dgkey).encode("utf-8") == (
            b'{"v":"KERI10JSON0000ed_","t":"iss","d":"EFQdb41xs1FwGz0m-Ekzwv9gwnpD8hKc4XGJ'
            b'3-jPUA6I","i":"EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU","s":"0","ri":"E'
            b'KWuqbpBPglFWnzZuD3f_DTCLwYd4ub1bWUZXdRB2g6C","dt":"2021-01-01T00:00:00.00000'
            b'0+00:00"}')
        number, diger = reg.ancs.get(keys=dgkey)
        assert number.num == seqner.sn
        assert diger.qb64 == rdiger.qb64

        # revoke vc with no backers
        rev = revoke(vcdig=vcdig.decode("utf-8"), regk=regk, dig=iss.said, version=Vrsn_1_0, kind=Kinds.json)

        # successfully anchor to a rotation event
        rseal = SealEvent(rev.ked["i"], rev.ked["s"], rev.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tev.update(rev, seqner=seqner, saider=diger)
        dgkey = dgKey(pre=vci, dig=rev.said)
        assert reg.tvts.get(keys=dgkey).encode("utf-8") == (
            b'{"v":"KERI10JSON000120_","t":"rev","d":"EEXxqWHCGw1XAkzEX_32xyRSboJDIwCKZUA9'
            b'WfBzn-jx","i":"EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU","s":"1","ri":"E'
            b'KWuqbpBPglFWnzZuD3f_DTCLwYd4ub1bWUZXdRB2g6C","p":"EFQdb41xs1FwGz0m-Ekzwv9gwn'
            b'pD8hKc4XGJ3-jPUA6I","dt":"2021-01-01T00:00:00.000000+00:00"}')
        # assert reg.ancs.get(keys=dgkey) == b'0AAAAAAAAAAAAAAAAAAAAABAECgc6yHeTRhsKh1M7k65feWZGCf_MG0dWoei5Q6SwgqU'.decode("utf-8")


def test_tever_backers(mockHelpingNowUTC, mockCoringRandomNonce):
    # registry with backer and receipt
    with openDB() as db, openKS() as kpr, openReger() as reg:
        valSecret = 'ABjD4nRlycmM5cPcAkfOATAp8wVldRsnc9f1tiwctXlw'

        # create receipt signer prefixer default code is non-transferable
        valSigner = Signer(qb64=valSecret, transferable=False)
        valPrefixer = Prefixer(qb64=valSigner.verfer.qb64)
        valpre = valPrefixer.qb64
        assert valpre == 'BPmRWtx8nwSzRdJ0zTvP5uBb0t3BSjjstDk0gTayFfjV'

        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)

        vcp = incept(hab.pre,
                              baks=[valpre],
                              toad=1,
                              cnfg=[],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre
        valCigar = valSigner.sign(ser=vcp.raw, index=0)

        # successfully anchor to a rotation event
        rseal = SealEvent(i=regk, s=vcp.ked["s"], d=vcp.said)

        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)

        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        rdiger = Diger(qb64=rotser.said)

        tev = Tever(serder=vcp, seqner=seqner, saider=rdiger, bigers=[valCigar], db=db, reger=reg)

        dgkey = dgKey(pre=regk, dig=vcp.said)
        assert reg.tvts.get(keys=dgkey).encode("utf-8") == (
            b'{"v":"KERI10JSON000129_","t":"vcp","d":"ECfzJv1hIYAF68tEDDSelka5aPNKg_pmdcZO'
            b'Ts0aubF-","i":"ECfzJv1hIYAF68tEDDSelka5aPNKg_pmdcZOTs0aubF-","ii":"EPst_DQ1d'
            b'8VCMGHB475dgKWCxO3qX4HlvW_4_lsrVZ9Q","s":"0","c":[],"bt":"1","b":["BPmRWtx8n'
            b'wSzRdJ0zTvP5uBb0t3BSjjstDk0gTayFfjV"],"n":"0AAUiJMii_rPXXCiLTEEaDT7"}')
        number, diger = reg.ancs.get(keys=dgkey)
        assert number.num == seqner.sn
        assert diger.qb64 == rdiger.qb64
        assert reg.tels.get(keys=regk, on=0).encode("utf-8") == b'ECfzJv1hIYAF68tEDDSelka5aPNKg_pmdcZOTs0aubF-'
        assert [tib.qb64b for tib in reg.tibs.get(keys=(regk, vcp.said))] == [b'AAAUr5RHYiDH8RU0ig-2Dp5h7rVKx89StH5M3CL60-cWEbgG-XmtW31pZlFicYgSPduJZUnD838_'
                                           b'QLbASSQLAZcC']
        assert reg.twes.get(keys=regk,on=0) == []

        debSecret = 'AKUotEE0eAheKdDJh9QvNmSEmO_bjIav8V_GmctGpuCQ'

        # create receipt signer prefixer default code is non-transferable
        debSigner = Signer(qb64=debSecret, transferable=False)
        debPrefixer = Prefixer(qb64=debSigner.verfer.qb64)
        debpre = debPrefixer.qb64
        assert debpre == 'BJLT5kDB54CewL9oqnWdPBC5vxZV30u3i6o9HVcWMhZd'

        vrt = rotate(regk, dig=vcp.said, baks=[valpre], adds=[debpre], version=Vrsn_1_0, kind=Kinds.json)
        valCigar = valSigner.sign(ser=vrt.raw, index=0)
        debCigar = debSigner.sign(ser=vrt.raw, index=1)

        # successfully anchor to a rotation event
        rseal = SealEvent(regk, vrt.ked["s"], vrt.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tev.update(serder=vrt, seqner=seqner, saider=diger, bigers=[valCigar, debCigar])

        assert tev.baks == ['BPmRWtx8nwSzRdJ0zTvP5uBb0t3BSjjstDk0gTayFfjV',
                            'BJLT5kDB54CewL9oqnWdPBC5vxZV30u3i6o9HVcWMhZd']

        vcdig = b'EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU'

        bis = backerIssue(vcdig=vcdig.decode("utf-8"), regk=regk, regsn=tev.sn, regd=tev.serder.said, version=Vrsn_1_0, kind=Kinds.json)
        valCigar = valSigner.sign(ser=bis.raw, index=0)
        debCigar = debSigner.sign(ser=bis.raw, index=1)

        # successfully anchor to a rotation event
        rseal = SealEvent(bis.ked["i"], bis.ked["s"], bis.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tev.update(bis, seqner=seqner, saider=diger, bigers=[valCigar, debCigar])

        vci = vcdig
        dgkey = dgKey(pre=vci, dig=bis.said)
        assert reg.tvts.get(keys=dgkey).encode("utf-8") == (b'{"v":"KERI10JSON000162_","t":"bis","d":"ECtlJanGHVM3-xcy7nrw06FyqqM-OZaewC28'
                                            b'3XpVjep3","i":"EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU","ii":"ECfzJv1hI'
                                            b'YAF68tEDDSelka5aPNKg_pmdcZOTs0aubF-","s":"0","ra":{"i":"ECfzJv1hIYAF68tEDDSe'
                                            b'lka5aPNKg_pmdcZOTs0aubF-","s":"1","d":"EOP4g7675ItLSVGbYsmpalH_UBQaJE-Ir5I83'
                                            b'carNegC"},"dt":"2021-01-01T00:00:00.000000+00:00"}')


def test_tevery():
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)

        vcp = incept(hab.pre,
                              baks=[],
                              toad=0,
                              cnfg=["NB"],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        # successfully anchor to a rotation event
        rseal = SealEvent(i=regk, s=vcp.ked["s"], d=vcp.said)

        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)

        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tvy = Tevery(reger=reg, db=db)

        tvy.processEvent(serder=vcp, seqner=seqner, saider=diger)

        assert regk in tvy.tevers
        tev = tvy.tevers[regk]
        assert tev.prefixer.qb64 == vcp.pre
        assert tev.sn == 0

        # send vcp again, get error
        with pytest.raises(LikelyDuplicitousError):
            tvy.processEvent(serder=vcp, seqner=seqner, saider=diger)

        # process issue vc event
        vcdig = b'EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU'

        iss = issue(vcdig=vcdig.decode("utf-8"), regk=regk, version=Vrsn_1_0, kind=Kinds.json)

        # successfully anchor to a rotation event
        rseal = SealEvent(iss.ked["i"], iss.ked["s"], iss.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tvy.processEvent(serder=iss, seqner=seqner, saider=diger)
        status = tev.vcState(vcdig.decode("utf-8"))
        assert status.et == Ilks.iss
        assert status.s == '0'

        # revoke the vc
        rev = revoke(vcdig=vcdig.decode("utf-8"), regk=regk, dig=iss.said, version=Vrsn_1_0, kind=Kinds.json)

        # successfully anchor to a rotation event
        rseal = SealEvent(rev.ked["i"], rev.ked["s"], rev.said)
        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser = SerderKERI(raw=rot)
        seqner = Seqner(sn=int(rotser.ked["s"], 16))
        #diger = rotser.saider
        diger = Diger(qb64=rotser.said)

        tvy.processEvent(serder=rev, seqner=seqner, saider=diger)
        status = tev.vcState(vcdig.decode("utf-8"))
        assert status.et == Ilks.rev
        assert status.s == '1'


def test_tevery_process_escrow(mockCoringRandomNonce):
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)

        vcp = incept(hab.pre,
                              baks=[],
                              toad=0,
                              cnfg=["NB"],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        # successfully anchor to a rotation event
        rseal = SealEvent(i=regk, s=vcp.ked["s"], d=vcp.said)

        seqner = Seqner(sn=1)
        # said of rotation
        rotsaid = b'EGe5uFh3t0JglSPQtJJoxCV1RlFoTBept1BPRk3o6hgh'
        diger = Diger(qb64b=rotsaid)

        tvy = Tevery(reger=reg, db=db)

        with pytest.raises(MissingAnchorError):  # Process before the Hab rotation event, will escrow
            tvy.processEvent(serder=vcp, seqner=seqner, saider=diger)

        assert regk not in tvy.tevers

        rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)  # Now rotate so the achoring KEL event gets into the database
        rotser = SerderKERI(raw=rot)
        assert rotser.saidb == diger.qb64b

        tvy.processEscrows()  # process escrows and now the Tever event is good.
        assert regk in tvy.tevers
        tev = tvy.tevers[regk]
        assert tev.prefixer.qb64 == vcp.pre
        assert tev.sn == 0


def test_tevery_process_escrow_anchorless_with_bigers(mockHelpingNowUTC, mockCoringRandomNonce):
    """Escrow a bis event with backer sigs (tibs non-empty), then unescrow so processEscrowAnchorless uses tibs.get."""
    with openDB() as db, openKS() as kpr, openReger() as reg:
        valSecret = 'ABjD4nRlycmM5cPcAkfOATAp8wVldRsnc9f1tiwctXlw'
        valSigner = Signer(qb64=valSecret, transferable=False)
        valPrefixer = Prefixer(qb64=valSigner.verfer.qb64)
        valpre = valPrefixer.qb64

        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)

        vcp = incept(hab.pre,
                              baks=[valpre],
                              toad=1,
                              cnfg=[],
                              code=MtrDex.Blake3_256, version=Vrsn_1_0, kind=Kinds.json)
        regk = vcp.pre

        rseal1 = SealEvent(i=regk, s=vcp.ked["s"], d=vcp.said)
        rot1 = hab.rotate(data=[rseal1._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser1 = SerderKERI(raw=rot1)
        seqner1 = Seqner(sn=int(rotser1.ked["s"], 16))
        diger1 = Diger(qb64=rotser1.said)

        tvy = Tevery(reger=reg, db=db)
        tvy.processEvent(serder=vcp, seqner=seqner1, saider=diger1,
                        wigers=[valSigner.sign(ser=vcp.raw, index=0)])
        assert regk in tvy.tevers

        # Use a distinct credential id so no TEL events exist for it (vcSn returns None, sno=0).
        vcdig = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU"
        bis = backerIssue(vcdig=vcdig, regk=regk, regsn=2, regd=vcp.said, version=Vrsn_1_0, kind=Kinds.json)
        biger = valSigner.sign(ser=bis.raw, index=0)

        rseal2 = SealEvent(i=bis.ked["i"], s=bis.ked["s"], d=bis.said)
        rot2 = hab.rotate(data=[rseal2._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
        rotser2 = SerderKERI(raw=rot2)
        rotsaid2 = rotser2.saidb

        db.kels.rem(keys=hab.pre, on=2)
        db.evts.rem(keys=(hab.pre, rotsaid2))

        with pytest.raises(MissingAnchorError):
            tvy.processEvent(serder=bis, seqner=Seqner(sn=2), saider=Diger(qb64b=rotsaid2), wigers=[biger])

        vci = vcdig.encode("utf-8") if isinstance(vcdig, str) else vcdig
        bis_saidb = bis.saidb if hasattr(bis.saidb, '__len__') else bis.said.encode("utf-8")
        tibs_found = list(reg.tibs.get(keys=(vci, bis_saidb)))
        assert len(tibs_found) >= 1

        db.kels.add(keys=hab.pre, on=2, val=rotsaid2)
        db.evts.put(keys=(hab.pre, rotsaid2), val=rotser2)

        # Unescrow: processEscrowAnchorless will load bigers from tibs and call processEvent
        tvy.processEscrows()

        assert regk in tvy.tevers
        tev = tvy.tevers[regk]
        assert tev.sn == 0
        # If unescrow succeeded, bis is in TEL and reprocessing raises duplicitous
        with pytest.raises(LikelyDuplicitousError):
            tvy.processEvent(serder=bis, seqner=Seqner(sn=2), saider=Diger(qb64b=rotsaid2), wigers=[biger])


def test_walk_edge_section():
    """Structural traversal of an ACDC Edge Section, independent of any validator.

    The Edge Section of an ACDC is an Edge-group and MAY nest further Edge-groups to
    arbitrary depth. Edges and Edge-groups are told apart by one thing only: "An Edge
    block MUST have a node, `n`, field. This differentiates an Edge block from an
    Edge-group block," and "An Edge-group MUST NOT have a node, `n`, field"
    (spec-body.md, "#### Block Types"). A label in the reserved union [d, u, n, s, o, w]
    carries a property of its own block; every other label names a nested block. The
    union, rather than each block type's own labels, is what bounds nested-block labels
    (ACDC spec, Edge Section > Edge-group > Labeled nested edge and edge-group fields)
    -- see test_walk_edge_section_skips_the_reserved_label_union.
    """
    said = "EAv8omZ-o3Pk45h72_WnIpt6LTWNzc8hmLjeblpxB9vz"
    other = "EBv8omZ-o3Pk45h72_WnIpt6LTWNzc8hmLjeblpxB9vz"

    # `n` is the discriminator, not the presence of nested blocks. A group holding a
    # single edge is still a group; an edge with no properties beyond `n` is still an
    # edge.
    assert isEdgeGroup(dict(d='', o="AND", one=dict(n=said)))
    assert isEdgeGroup(dict(d=''))
    assert not isEdgeGroup(dict(n=said))
    assert not isEdgeGroup(dict(d='', u='0AB', n=said, s='', o="I2I", w='1'))

    # Flat section: the section itself is yielded as a group, its edge as an edge.
    flat = dict(d=said, one=dict(n=other, o="NI2I"))
    assert list(walkEdgeSection(flat)) == [
        ((), flat, True),
        (('one',), dict(n=other, o="NI2I"), False),
    ]

    # Nested group. Paths locate each block from the section down; the section's own
    # path is empty. Labels are only locally unique, so the path -- not the label --
    # is what identifies an edge within a section.
    inner = dict(d='', o="AND", work=dict(n=said), citizenship=dict(n=other))
    section = dict(d='', endorsed=inner, direct=dict(n=said))
    assert [(p, g) for p, _, g in walkEdgeSection(section)] == [
        ((), True),
        (('endorsed',), True),
        (('endorsed', 'work'), False),
        (('endorsed', 'citizenship'), False),
        (('direct',), False),
    ]
    assert [p for p, _ in edgesOf(section)] == [
        ('endorsed', 'work'), ('endorsed', 'citizenship'), ('direct',)]

    # Reserved Edge-group labels are properties of the group, never nested blocks.
    # `u` and `w` matter here: both are scalars today, but a walker that skipped only
    # `d` and `o` and leaned on "not a dict" to drop the rest would misclassify any
    # future block-valued reserved field instead of ignoring it.
    reserved = dict(d='', u='0ABhY2Rjc3BlY3dvcmtyYXcw', o="AND", w='2',
                    one=dict(n=said))
    assert [p for p, _ in edgesOf(reserved)] == [('one',)]

    # Compact and simple-compact Edge forms put the Edge block's SAID in place of the
    # block. Resolving one needs the Edge block, which keripy does not store apart
    # from its ACDC, so these are skipped -- deliberately, and documented as deferred
    # rather than silently dropped.
    assert [p for p, _ in edgesOf(dict(d='', compact=said, one=dict(n=other)))] == \
           [('one',)]

    # A compact Edge Section is just its SAID, with no blocks to walk at all, and an
    # empty section has no edges. Neither is an error.
    assert list(edgesOf(said)) == []
    assert list(walkEdgeSection(said)) == []
    assert list(edgesOf({})) == []

    # The Edge Section is an Edge-group, so it MUST NOT carry a node, `n`, field --
    # a section written as if it were a single bare Edge is malformed. It fails
    # closed rather than being read as either one edge or no edges: before this
    # change the same input crashed the verifier with a TypeError (indexing a str)
    # while Reger.sources quietly returned no artifacts at all.
    with pytest.raises(ValidationError):
        list(edgesOf(dict(d='', n=said, o="I2I")))

    # Nesting is bounded. SAID references make a cycle infeasible to build, so this
    # is a stack guard, not a cycle guard: a hand-crafted section cannot recurse the
    # verifier to death. It fails with a ValidationError naming where it gave up --
    # not a MissingChainError, since retrying cannot make the section shallower.
    deep = cur = dict(d='')
    for i in range(MaxEdgeGroupDepth + 2):
        nxt = dict(d='')
        cur[f'g{i}'] = nxt
        cur = nxt
    cur['leaf'] = dict(n=said)
    with pytest.raises(ValidationError) as excinfo:
        list(edgesOf(deep))
    assert str(MaxEdgeGroupDepth) in str(excinfo.value)

    # A section exactly at the bound still traverses.
    ok = cur = dict(d='')
    for i in range(MaxEdgeGroupDepth - 1):
        nxt = dict(d='')
        cur[f'g{i}'] = nxt
        cur = nxt
    cur['leaf'] = dict(n=said)
    assert len(list(edgesOf(ok))) == 1

    """End Test"""


def test_walk_edge_section_skips_the_reserved_label_union():
    """A reserved label is a property of its block, even one the block does not define.

    The walker skipped only the Edge-group's own reserved labels, [d, u, o, w], and
    treated everything else as a nested block. But the spec bounds nested blocks by the
    *union* of both label sets: Edge-groups and Edges nested in an Edge-group "MAY
    appear as labeled fields whose labels are not any of the reserved field labels for
    either Edge-groups or Edges, namely, [d, u, n, s, o, w]" (ACDC spec, Edge Section >
    Edge-group > Labeled nested edge and edge-group fields). So `s` on an Edge-group can
    never name a nested block, and a walker that treats it as one is reading a property
    as structure.

    The consequence is not a dropped constraint, it is a fabricated edge. keripy's v2
    IPEX path accepts an inline schema *document* as a group's `s` (ipexing.py:806-820,
    the group-level pin at :875). Walked under the old skip set, that document is
    classified as an Edge-group -- it has no `n` -- and recursed into, so a `properties`
    subschema whose own label happens to carry an `n` is yielded as an Edge. The
    verifier then resolves and validates a far node that the Issuer never linked, at a
    SAID taken from a schema.

    `n` needs no test of its own: a block carrying it is an Edge, so it never reaches
    the group's label loop.
    """
    said = "EAv8omZ-o3Pk45h72_WnIpt6LTWNzc8hmLjeblpxB9vz"
    other = "EBv8omZ-o3Pk45h72_WnIpt6LTWNzc8hmLjeblpxB9vz"

    # A string-valued `s` -- the ordinary group-level schema pin.
    pinned = dict(d='', o="AND", s=said, one=dict(n=other))
    assert [p for p, _ in edgesOf(pinned)] == [('one',)]

    # A Mapping-valued `s` -- the inline schema form. Only `one` is an edge; nothing
    # inside the schema document is structure.
    inline = dict(d='', o="AND",
                  s={'$id': said, 'properties': {'bogus': {'n': said}}},
                  one=dict(n=other))
    assert [p for p, _ in edgesOf(inline)] == [('one',)]
    assert [(p, g) for p, _, g in walkEdgeSection(inline)] == [
        ((), True),
        (('one',), False),
    ]

    """End Test"""




# ---------------------------------------------------------------------------
# W-50 (ADR-012 Set W, LC-DIAG): per-invocation TEL diagnostics.
# Tevery stores the sink; Tever never does. Tevery.processEvent passes it to a
# new Tever (vcp) or to a cached/restored Tever.update (vrt, bis, brv), which
# forwards it into valAnchorBigs. None omits the keyword everywhere.
# ---------------------------------------------------------------------------

import builtins
import inspect

from keri.core import Salter
from keri.vdr import eventing as w50ev

W50_TYPE_ERROR = "diagnostic must be callable or None"
W50_CODE = "tever.anchor.backer"


class W50Sink:
    def __init__(self, raises=None):
        self.calls, self.raises = [], raises

    def __call__(self, *args, **kwa):
        self.calls.append((args, kwa))
        if self.raises is not None:
            raise self.raises


class W50Falsey(W50Sink):
    def __bool__(self):
        return False


class W50Hostile:
    """Not callable; formatting it in an error message would fail the test."""

    def __repr__(self):
        raise AssertionError("formatted the rejected object")

    __str__ = __repr__

    def __bool__(self):
        raise AssertionError("tested the truth of the rejected object")


def _w50_poison_print(monkeypatch):
    """Poison print; return the record of attempts (kept even if a handler swallows the raise)."""
    printed = []

    def poisoned(*args, **kwa):
        printed.append(args)
        raise AssertionError("selected branch printed")
    monkeypatch.setattr(builtins, "print", poisoned)
    return printed


def _w50_anchor(hab, serder):
    rseal = SealEvent(serder.ked["i"], serder.ked["s"], serder.said)
    rot = hab.rotate(data=[rseal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0, kind=Kinds.json)
    rotser = SerderKERI(raw=rot)
    return Seqner(sn=int(rotser.ked["s"], 16)), Diger(qb64=rotser.said)


def _w50_events(hab):
    """vcp (1 backer), vrt (2), bis (2), brv (2): seven natural backer iterations."""
    val, deb = Salter(raw=b"w50-backer-salt0").signers(count=2, transferable=False, temp=True)
    vcp = incept(hab.pre, baks=[val.verfer.qb64], toad=1, cnfg=[], code=MtrDex.Blake3_256,
                 version=Vrsn_1_0, kind=Kinds.json)
    regk = vcp.pre
    events = [("vcp", vcp, [val.sign(ser=vcp.raw, index=0)])]
    vrt = rotate(regk, dig=vcp.said, baks=[val.verfer.qb64], adds=[deb.verfer.qb64],
                 version=Vrsn_1_0, kind=Kinds.json)
    events.append(("vrt", vrt, [val.sign(ser=vrt.raw, index=0), deb.sign(ser=vrt.raw, index=1)]))
    vcdig = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU"
    bis = backerIssue(vcdig=vcdig, regk=regk, regsn=1, regd=vrt.said, version=Vrsn_1_0, kind=Kinds.json)
    events.append(("bis", bis, [val.sign(ser=bis.raw, index=0), deb.sign(ser=bis.raw, index=1)]))
    brv = backerRevoke(vcdig=vcdig, regk=regk, regsn=1, regd=vrt.said, dig=bis.said,
                       version=Vrsn_1_0, kind=Kinds.json)
    events.append(("brv", brv, [val.sign(ser=brv.raw, index=0), deb.sign(ser=brv.raw, index=1)]))
    out = []
    for ilk, serder, bigers in events:
        seqner, saider = _w50_anchor(hab, serder)
        out.append((ilk, serder, seqner, saider, bigers))
    return regk, [val.verfer.qb64, deb.verfer.qb64], out


def _w50_tel(reg, regk):
    """A comparable raw snapshot of the TEL outcome in the registry stores."""
    snap = {}
    for name in ("tvts", "tels", "tibs", "ancs", "twes", "states", "oots", "baks"):
        sub = getattr(reg, name, None)
        if sub is None:
            continue
        with reg.env.begin(db=sub.sdb) as txn:
            snap[name] = [(bytes(k), bytes(v)) for k, v in txn.cursor().iternext()]
    return snap


def _w50_run(sink, monkeypatch=None, spy=None):
    """Process the four TEL paths through one Tevery; return (codes, tel snapshot, tevers)."""
    with openDB() as db, openKS() as kpr, openReger() as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        regk, baks, events = _w50_events(hab)
        kw = {} if sink is None else dict(diagnostic=sink)
        tvy = Tevery(reger=reg, db=db, **kw)
        for ilk, serder, seqner, saider, bigers in events:
            tvy.processEvent(serder=serder, seqner=seqner, saider=saider, wigers=bigers)
        return regk, baks, _w50_tel(reg, regk), dict.__getitem__(reg.tevers, regk)


W50_SIGNATURES = {
    "Tevery": "(reger=None, db=None, local=False, lax=False, cues=None, rvy=None, *, diagnostic=None)",
    "Tever": "(cues=None, rsr=None, serder=None, seqner=None, saider=None, bigers=None, db=None, "
             "reger=None, noBackers=None, estOnly=None, regk=None, local=False, *, diagnostic=None)",
    "Tever.update": "(self, serder, seqner=None, saider=None, bigers=None, *, diagnostic=None)",
    "Tever.issue": "(self, serder, seqner, saider, sn, bigers=None, *, diagnostic=None)",
    "Tever.revoke": "(self, serder, seqner, saider, sn, bigers=None, *, diagnostic=None)",
    "Tever.valAnchorBigs": "(self, serder, seqner, saider, bigers, toad, baks, *, diagnostic=None)",
}


def test_w50_tel_signatures_are_exactly_the_adr012_abi():
    for name, expected in W50_SIGNATURES.items():
        obj = w50ev
        for part in name.split("."):
            obj = getattr(obj, part)
        assert str(inspect.signature(obj)) == expected, name


def test_w50_default_prints_one_bak_line_per_backer_on_all_four_paths(capsys):
    regk, baks, tel, tever = _w50_run(None)
    val, deb = baks
    assert capsys.readouterr().out == "".join(f"BAK : {b}\n" for b in [val, val, deb, val, deb, val, deb])
    assert not hasattr(tever, "diagnostic") and len(tel["tels"]) == 4 and tel["states"]


def test_w50_default_call_shape_omits_the_keyword(monkeypatch, capsys):
    seen = []
    for name in ("update", "issue", "revoke", "valAnchorBigs"):
        orig = getattr(Tever, name)

        def spy(self, *pa, _orig=orig, _name=name, **kwa):
            seen.append((_name, "diagnostic" in kwa))
            return _orig(self, *pa, **kwa)
        monkeypatch.setattr(Tever, name, spy)
    init = Tever.__init__

    def initSpy(self, *pa, **kwa):
        seen.append(("__init__", "diagnostic" in kwa))
        return init(self, *pa, **kwa)
    monkeypatch.setattr(Tever, "__init__", initSpy)
    _w50_run(None)
    assert ("__init__", False) in seen and ("issue", False) in seen and ("revoke", False) in seen
    assert [n for n, _ in seen].count("valAnchorBigs") == 4
    assert not [s for s in seen if s[1]]


@pytest.mark.parametrize("mode", ["recording", "falsey", "noop"])
def test_w50_selected_emits_only_the_code_once_per_backer_iteration(monkeypatch, capsys, mode):
    sink = {"recording": W50Sink(), "falsey": W50Falsey(), "noop": (lambda code: None)}[mode]
    printed = _w50_poison_print(monkeypatch)
    regk, baks, tel, tever = _w50_run(sink)
    assert capsys.readouterr() == ("", "") and printed == []
    if mode != "noop":
        assert sink.calls == [((W50_CODE,), {})] * 7
    assert not hasattr(tever, "diagnostic") and tel["tels"]


def test_w50_selected_and_default_reach_the_same_tel_outcome(mockHelpingNowUTC, mockCoringRandomNonce,
                                                              capsys):
    _, _, default, _ = _w50_run(None)
    raising = W50Sink(raises=RuntimeError("w50-sentinel"))
    _, _, selected, _ = _w50_run(raising)
    assert len(raising.calls) == 7            # ordinary sink failures were contained
    assert selected == default


@pytest.mark.parametrize("exc", [KeyboardInterrupt(), SystemExit(3), GeneratorExit()])
def test_w50_process_control_from_the_sink_stays_visible(exc):
    with pytest.raises(type(exc)):
        _w50_run(W50Sink(raises=exc))


@pytest.mark.parametrize("bad", [0, "", b"", "print", W50Hostile()])
def test_w50_tel_entries_validate_the_sink_first(monkeypatch, bad):
    def boom(*a, **k):
        raise AssertionError("effect before validation")
    monkeypatch.setattr(w50ev, "Baser", boom)
    monkeypatch.setattr(w50ev, "Reger", boom)
    for call in (lambda: Tevery(diagnostic=bad),
                 lambda: Tever(diagnostic=bad)):                 # before the missing-state ValueError
        with pytest.raises(TypeError) as ex:
            call()
        assert str(ex.value) == W50_TYPE_ERROR
    tever = object.__new__(Tever)
    poison = W50Hostile()
    for call in (lambda: tever.update(poison, diagnostic=bad),
                 lambda: tever.issue(poison, None, None, 0, diagnostic=bad),
                 lambda: tever.revoke(poison, None, None, 0, diagnostic=bad),
                 lambda: tever.valAnchorBigs(poison, None, None, None, 0, [poison], diagnostic=bad)):
        with pytest.raises(TypeError) as ex:
            call()
        assert str(ex.value) == W50_TYPE_ERROR


def test_w50_cached_restored_and_shared_tevers_stay_independent(monkeypatch, capsys):
    """Two Teverys share one Reger: only the one holding the sink emits codes, a
    restored Tever receives the sink per call, and no Tever ever stores it."""
    with openDB() as db, openKS() as kpr, openReger(db=db) as reg:     # db lets the cache restore
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        regk, (val, deb), events = _w50_events(hab)
        sink = W50Sink()
        quiet, loud = Tevery(reger=reg, db=db, diagnostic=sink), Tevery(reger=reg, db=db)
        (_, vcp, s0, d0, b0), (_, vrt, s1, d1, b1), (_, bis, s2, d2, b2), (_, brv, s3, d3, b3) = events

        quiet.processEvent(serder=vcp, seqner=s0, saider=d0, wigers=b0)        # new Tever
        assert sink.calls == [((W50_CODE,), {})] and capsys.readouterr().out == ""
        first = dict.__getitem__(reg.tevers, regk)

        loud.processEvent(serder=vrt, seqner=s1, saider=d1, wigers=b1)         # cached, default
        assert capsys.readouterr().out == f"BAK : {val}\nBAK : {deb}\n" and len(sink.calls) == 1
        assert dict.__getitem__(reg.tevers, regk) is first

        dict.__delitem__(reg.tevers, regk)                                     # drop the cache only
        quiet.processEvent(serder=bis, seqner=s2, saider=d2, wigers=b2)        # restored, selected
        restored = dict.__getitem__(reg.tevers, regk)
        assert restored is not first and len(sink.calls) == 3 and capsys.readouterr().out == ""

        loud.processEvent(serder=brv, seqner=s3, saider=d3, wigers=b3)         # restored, default
        assert capsys.readouterr().out == f"BAK : {val}\nBAK : {deb}\n" and len(sink.calls) == 3
        assert not hasattr(first, "diagnostic") and not hasattr(restored, "diagnostic")
        assert quiet.diagnostic is sink and loud.diagnostic is None
        assert all(call == ((W50_CODE,), {}) for call in sink.calls)
        assert val not in repr(sink.calls) and deb not in repr(sink.calls)


# ---------------------------------------------------------------------------
# W-59 (H-23, W-58): the anchorless (taes) and out-of-order (oots) escrows
# keep a pending TEL candidate (F-66) and remove only the digest that was
# decided (F-67). Real Reger/Baser stores; the escrow loops' own log records
# give each decision's exception class independently of the deletion.

import logging
from contextlib import contextmanager

from keri import OutOfOrderError
from keri.core import Number

W59_DT = "2026-12-21T00:00:0{}.000000+00:00"
W59_VCDIG = "EEBp64Aw2rsjdJpAR0e2qCq3jX7q7gLld3LjAwZgaLXU"
W59_OTHER = "ECCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"


class W59Records(logging.Handler):
    def __init__(self):
        super().__init__(level=1)
        self.records = []

    def emit(self, record):
        self.records.append(record)


@contextmanager
def w59_log(monkeypatch):
    """Swap the escrow module's shared logger for a private DEBUG one (the
    shared logger also writes to syslog); yield the captured records."""
    handler = W59Records()
    private = logging.Logger("w59.capture", level=logging.DEBUG)
    private.propagate = False
    private.addHandler(handler)
    with monkeypatch.context() as m:
        m.setattr(w50ev, "logger", private)
        yield handler.records


def w59_decisions(records, tag):
    """(outcome, exception class, message) of each escrow decision logged
    for queue ``tag`` ("ANC" or "OOO")."""
    out = []
    for r in records:
        if not isinstance(r.msg, str) or not r.msg.startswith(f"Tevery {tag} unescrow"):
            continue
        outcome = ("kept" if "unescrow failed" in r.msg else
                   "removed" if "unescrowed" in r.msg else "accepted")
        if outcome == "accepted":
            continue
        out.append((outcome, r.exc_info[0] if r.exc_info else None, str(r.args[0]) if r.args else ""))
    return out


def w59_queue(sub):
    return [(keys[0], on, val) for keys, on, val in sub.getAllItemIter()]


def w59_tels(reg, pre):
    return [(on, val) for (_,), on, val in reg.tels.getAllItemIter(keys=pre)]


@contextmanager
def w59_stores():
    with openDB() as db, openKS() as kpr, openReger(db=db) as reg:
        hby, hab = buildHab(db, kpr, version=Vrsn_1_0, kind=Kinds.json)
        yield db, hab, reg, Tevery(reger=reg, db=db)


def w59_vcp(hab):
    return incept(hab.pre, baks=[], toad=0, cnfg=[TraitDex.NoBackers], code=MtrDex.Blake3_256,
                  version=Vrsn_1_0, kind=Kinds.json)


def w59_record_anchor(reg, serder, seqner, saider):
    """The anchor couple, written exactly as the group Registrar does once
    the Counselor completes (credentialing.Registrar.processMultisigEscrow)."""
    reg.ancs.put(keys=dgKey(serder.pre, serder.said), val=(Number(num=seqner.sn), Diger(qb64=saider.qb64)))


def w59_pending_vcp(hab, reg, tvy):
    """A valid vcp received before its group anchor exists: escrowed
    anchorless with its raw event, and no anchor couple."""
    vcp = w59_vcp(hab)
    with pytest.raises(MissingAnchorError):
        tvy.processEvent(serder=vcp)
    assert w59_queue(reg.taes) == [(vcp.pre, 0, vcp.said)]
    assert reg.tvts.get(keys=dgKey(vcp.pre, vcp.said)) is not None
    assert reg.ancs.get(keys=dgKey(vcp.pre, vcp.said)) is None
    return vcp


def w59_not_accepted(reg, tvy, vcp):
    assert w59_tels(reg, vcp.pre) == []
    assert vcp.pre not in dict.keys(reg.tevers) and reg.states.get(keys=vcp.pre) is None


def test_w59_f66_unanchored_vcp_stays_pending_until_its_anchor_arrives(monkeypatch):
    with w59_stores() as (db, hab, reg, tvy):
        vcp = w59_pending_vcp(hab, reg, tvy)
        raw = reg.tvts.get(keys=dgKey(vcp.pre, vcp.said))
        with w59_log(monkeypatch) as records:
            for n in (1, 2, 3):                                   # repeated unanchored passes
                tvy.processEscrowAnchorless()
                assert w59_queue(reg.taes) == [(vcp.pre, 0, vcp.said)], n
                assert reg.tvts.get(keys=dgKey(vcp.pre, vcp.said)) == raw
                w59_not_accepted(reg, tvy, vcp)
        msg = f"ANC Missing escrowed anchor at dig = {vcp.said}"
        assert w59_decisions(records, "ANC") == [("kept", MissingAnchorError, msg)] * 3

        seqner, saider = _w50_anchor(hab, vcp)                    # the group's anchor, through the KEL
        w59_record_anchor(reg, vcp, seqner, saider)
        with w59_log(monkeypatch) as records:
            tvy.processEscrowAnchorless()
        assert w59_decisions(records, "ANC") == []
        assert w59_queue(reg.taes) == []
        assert w59_tels(reg, vcp.pre) == [(0, vcp.said)]          # accepted exactly once
        assert tvy.tevers[vcp.pre].sn == 0 and reg.states.get(keys=vcp.pre) is not None
        number, diger = reg.ancs.get(keys=dgKey(vcp.pre, vcp.said))
        assert (number.num, diger.qb64) == (seqner.sn, saider.qb64)   # (ctel is the Registrar's: CLI test)

        before = _w50_tel(reg, vcp.pre)
        with w59_log(monkeypatch) as records:
            tvy.processEscrowAnchorless()                         # idempotent
            tvy.processEscrows()
        assert _w50_tel(reg, vcp.pre) == before and w59_decisions(records, "ANC") == []


def test_w59_anchor_recorded_before_the_first_pass_is_accepted_on_it():
    """Control: the same path with the anchor in place before any pass."""
    with w59_stores() as (db, hab, reg, tvy):
        vcp = w59_pending_vcp(hab, reg, tvy)
        seqner, saider = _w50_anchor(hab, vcp)
        w59_record_anchor(reg, vcp, seqner, saider)
        tvy.processEscrowAnchorless()
        assert w59_queue(reg.taes) == [] and w59_tels(reg, vcp.pre) == [(0, vcp.said)]
        assert tvy.tevers[vcp.pre].sn == 0


def test_w59_an_anchor_that_does_not_seal_the_event_keeps_it_pending(monkeypatch):
    """Negative: the recorded anchor is a real KEL event that seals something
    else, so the event is not accepted and stays pending (MissingAnchorError)."""
    with w59_stores() as (db, hab, reg, tvy):
        vcp = w59_pending_vcp(hab, reg, tvy)
        seal = SealEvent(i=vcp.pre, s="0", d=W59_OTHER)
        rot = SerderKERI(raw=hab.rotate(data=[seal._asdict()], framed=True, gvrsn=Vrsn_1_0, version=Vrsn_1_0,
                                        kind=Kinds.json))
        w59_record_anchor(reg, vcp, Seqner(sn=int(rot.ked["s"], 16)), Diger(qb64=rot.said))
        with w59_log(monkeypatch) as records:
            for _ in range(2):
                tvy.processEscrowAnchorless()
                assert w59_queue(reg.taes) == [(vcp.pre, 0, vcp.said)]
                w59_not_accepted(reg, tvy, vcp)
        assert [(o, e) for o, e, _ in w59_decisions(records, "ANC")] == [("kept", MissingAnchorError)] * 2


@pytest.mark.parametrize("queue,tag", [("taes", "ANC"), ("oots", "OOO")])
def test_w59_missing_raw_event_is_a_validation_error_removing_only_that_digest(monkeypatch, queue, tag):
    with w59_stores() as (db, hab, reg, tvy):
        sub = getattr(reg, queue)
        sub.add(keys=W59_VCDIG, on=0, val=W59_OTHER)              # no tvts row for this digest
        keep = issue(vcdig=W59_VCDIG, regk=w59_vcp(hab).pre, version=Vrsn_1_0, dt=W59_DT.format(1))
        sub.add(keys=W59_VCDIG, on=0, val=keep.said)              # a sibling waiting for its anchor
        reg.tvts.put(keys=dgKey(keep.pre, keep.said), val=keep.raw)
        if queue == "oots":
            reg.ancs.put(keys=dgKey(keep.pre, keep.said), val=(Number(num=1), Diger(qb64=W59_OTHER)))
        with w59_log(monkeypatch) as records:
            getattr(tvy, "processEscrowAnchorless" if queue == "taes" else "processEscrowOutOfOrders")()
        removed = [d for d in w59_decisions(records, tag) if d[0] == "removed"]
        assert removed == [("removed", ValidationError, f"{tag} Missing escrowed event at dig = {W59_OTHER}")]
        assert w59_queue(sub) == [(W59_VCDIG, 0, keep.said)]


def test_w59_oots_missing_anchor_is_still_a_validation_error_and_removed(monkeypatch):
    """Out-of-order escrow without an anchor couple stays distinct from the
    anchorless queue: ValidationError, and only that digest is removed."""
    with w59_stores() as (db, hab, reg, tvy):
        regk = w59_vcp(hab).pre
        gone, keep = (issue(vcdig=W59_VCDIG, regk=regk, version=Vrsn_1_0, dt=W59_DT.format(i)) for i in (1, 2))
        for serder in (gone, keep):
            reg.tvts.put(keys=dgKey(serder.pre, serder.said), val=serder.raw)
            reg.oots.add(keys=serder.pre, on=0, val=serder.said)
        reg.ancs.put(keys=dgKey(keep.pre, keep.said), val=(Number(num=1), Diger(qb64=W59_OTHER)))
        with w59_log(monkeypatch) as records:
            tvy.processEscrowOutOfOrders()
        removed = [d for d in w59_decisions(records, "OOO") if d[1] is ValidationError]
        assert removed[0] == ("removed", ValidationError, f"OOO Missing escrowed anchor at dig = {gone.said}")
        assert gone.said not in [v for *_, v in w59_queue(reg.oots)]
        assert reg.tvts.get(keys=dgKey(gone.pre, gone.said)) is not None        # escrow row only


def test_w59_out_of_order_revocation_waits_for_its_issuance(monkeypatch):
    """A real out-of-order predecessor wait: the revocation is kept while the
    issuance is missing and accepted once the issuance is."""
    with w59_stores() as (db, hab, reg, tvy):
        vcp = w59_vcp(hab)
        tvy.processEvent(serder=vcp, **dict(zip(("seqner", "saider"), _w50_anchor(hab, vcp))))
        iss = issue(vcdig=W59_VCDIG, regk=vcp.pre, version=Vrsn_1_0, dt=W59_DT.format(1))
        rev = revoke(vcdig=W59_VCDIG, regk=vcp.pre, dig=iss.said, version=Vrsn_1_0, dt=W59_DT.format(2))
        iss_anchor, rev_anchor = _w50_anchor(hab, iss), _w50_anchor(hab, rev)
        with pytest.raises(OutOfOrderError):
            tvy.processEvent(serder=rev, seqner=rev_anchor[0], saider=rev_anchor[1])
        with w59_log(monkeypatch) as records:
            for _ in range(2):
                tvy.processEscrowOutOfOrders()
                # distinct digests: re-escrow at sn > 0 can repeat a row (dbing.putOnIoDupVals
                # checks duplicates at on=0 only; outside W-59, see evidence residuals)
                assert {(k, on, v) for k, on, v in w59_queue(reg.oots)} == {(rev.pre, 1, rev.said)}
        assert w59_decisions(records, "OOO") == []
        tvy.processEvent(serder=iss, seqner=iss_anchor[0], saider=iss_anchor[1])
        tvy.processEscrowOutOfOrders()
        assert w59_queue(reg.oots) == []
        assert w59_tels(reg, W59_VCDIG) == [(0, iss.said), (1, rev.said)]
        assert tvy.tevers[vcp.pre].vcSn(W59_VCDIG) == 1


W59_PENDING = {"taes": MissingAnchorError, "oots": OutOfOrderError}


@pytest.mark.parametrize("queue", ["taes", "oots"])
@pytest.mark.parametrize("branch", ["success", "error", "both"])
@pytest.mark.parametrize("first", ["decided", "sibling"])
def test_w59_f67_a_decision_removes_only_its_own_digest(monkeypatch, queue, branch, first):
    """Two digests at one prefix and ordinal: one is decided (accepted, or
    rejected by the generic path) while its sibling stays pending for the
    queue's own reason, or is separately rejected ("both"). An adjacent
    ordinal and another prefix stay pending. Real iteration and removal;
    only processEvent's outcome is controlled."""
    with w59_stores() as (db, hab, reg, tvy):
        sub = getattr(reg, queue)
        regk = w59_vcp(hab).pre
        decided, sibling = (issue(vcdig=W59_VCDIG, regk=regk, version=Vrsn_1_0, dt=W59_DT.format(i)) for i in (1, 2))
        adjacent = revoke(vcdig=W59_VCDIG, regk=regk, dig=decided.said, version=Vrsn_1_0, dt=W59_DT.format(3))
        other = issue(vcdig=W59_OTHER, regk=regk, version=Vrsn_1_0, dt=W59_DT.format(4))
        order = [decided, sibling] if first == "decided" else [sibling, decided]
        for serder in (*order, adjacent, other):
            reg.tvts.put(keys=dgKey(serder.pre, serder.said), val=serder.raw)
            reg.ancs.put(keys=dgKey(serder.pre, serder.said), val=(Number(num=1), Diger(qb64=W59_OTHER)))
            sub.add(keys=serder.pre, on=serder.sn, val=serder.said)
        assert [v for k, on, v in w59_queue(sub) if (k, on) == (W59_VCDIG, 0)] == [s.said for s in order]

        visits = []

        def controlled(serder, seqner=None, saider=None, wigers=None, **kwa):
            visits.append(serder.said)
            if serder.said == decided.said:
                if branch == "success":
                    return None
                raise ValidationError("rejected")
            if serder.said == sibling.said and branch == "both":
                raise ValidationError("rejected")
            raise W59_PENDING[queue]("still pending")

        monkeypatch.setattr(tvy, "processEvent", controlled)
        run = tvy.processEscrowAnchorless if queue == "taes" else tvy.processEscrowOutOfOrders
        run()
        assert sorted(visits) == sorted(s.said for s in (decided, sibling, adjacent, other))   # no cursor skip
        survivors = [s for s in (sibling, adjacent, other) if not (s is sibling and branch == "both")]
        assert sorted(v for *_, v in w59_queue(sub)) == sorted(s.said for s in survivors)
        for s in (decided, sibling, adjacent, other):
            assert reg.tvts.get(keys=dgKey(s.pre, s.said)) is not None      # escrow rows only
        visits.clear()
        run()
        assert sorted(visits) == sorted(s.said for s in survivors)
        assert sorted(v for *_, v in w59_queue(sub)) == sorted(s.said for s in survivors)



# ---------------------------------------------------------------------------
# H-24 / F-71 (W-64): an escrowed sn=1 TEL event stays one row across retry
# passes and redeliveries, then drains on its prerequisite (W-63 Part 1,
# F-72 fixtures). Separate issuer and validator Haberies; the validator
# learns the issuer's KEL only from its signed replay.
# ---------------------------------------------------------------------------

H24_VC = {"T1": "EBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", "T2": "ECCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC",
          "T3": "EDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", "T4": "EFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"}


class H24World:
    """An issuer with a registry whose vcp the validator has accepted."""

    def __init__(self, issuer_hby, validator_hby, reger):
        from keri.core import eventing as kev
        self.hab = issuer_hby.makeHab(name="issuer", transferable=True)
        self.kvy = kev.Kevery(db=validator_hby.db, lax=False, local=False)
        self.reger = reger
        self.tvy = Tevery(reger=reger, db=validator_hby.db, local=False)
        self.vcp = incept(self.hab.pre, baks=[], toad=0, cnfg=[TraitDex.NoBackers], version=Vrsn_1_0)
        couple = self.anchor(self.vcp)
        self.feed()
        self.tvy.processEvent(serder=self.vcp, seqner=couple[0], saider=couple[1])
        assert self.reger.tevers[self.vcp.pre].sn == 0

    def anchor(self, serder):
        """Seal ``serder`` in a new issuer interaction; its (Seqner, Diger)."""
        self.hab.interact(data=[dict(i=serder.pre, s=serder.snh, d=serder.said)])
        kever = self.hab.kever
        return Seqner(sn=kever.sn), Diger(qb64=kever.serder.said)

    def feed(self):
        from keri.core import parsing
        parsing.Parser().parse(ims=bytearray(self.hab.replay()), kvy=self.kvy)

    def iss_rev(self, tag):
        iss = issue(vcdig=H24_VC[tag], regk=self.vcp.pre, version=Vrsn_1_0, dt="2026-01-01T00:00:00.000000+00:00")
        rev = revoke(vcdig=H24_VC[tag], regk=self.vcp.pre, dig=iss.said, version=Vrsn_1_0,
                     dt="2026-01-02T00:00:00.000000+00:00")
        return iss, rev

    def accept(self, serder, couple):
        self.tvy.processEvent(serder=serder, seqner=couple[0], saider=couple[1])

    def rows(self, sub, serder):
        """Physical escrow rows for this event: prefix, sn and digest."""
        return sum(1 for pre, on, said in w59_queue(sub)
                   if (pre, on, said) == (serder.pre, serder.sn, serder.said))

    def accepted(self, serder):
        return [said for on, said in w59_tels(self.reger, serder.pre) if on == serder.sn]


@contextmanager
def h24_world():
    from keri.app import habbing
    from keri.core.signing import Salter
    from keri.vdr.eventing import Reger
    with habbing.openHby(name="h24iss", temp=True, salt=Salter(raw=b"h24-issuer-salt0").qb64) as issuer, \
            habbing.openHby(name="h24val", temp=True, salt=Salter(raw=b"h24-validr-salt0").qb64) as validator:
        reger = Reger(name="h24val", temp=True)
        try:
            yield H24World(issuer, validator, reger)
        finally:
            reger.close(clear=True)


def h24_retry(world, sub, serder, sweep, redeliver, pending):
    """Rows after the escrow, after each of four passes and after each of two
    unchanged redeliveries; the event is never accepted meanwhile."""
    counts = [world.rows(sub, serder)]
    for _ in range(4):
        sweep()
        counts.append(world.rows(sub, serder))
        assert world.accepted(serder) == []
    for _ in range(2):
        with pytest.raises(pending):
            redeliver()
        counts.append(world.rows(sub, serder))
        assert world.accepted(serder) == []
    return counts


def h24_drained(world, sub, serder, sweep):
    assert world.rows(sub, serder) == 0 and world.accepted(serder) == [serder.said]
    sweep()                                                     # stable on another pass
    assert world.rows(sub, serder) == 0 and world.accepted(serder) == [serder.said]


def test_h24_t1_oots_missing_predecessor_stays_one_row_then_drains():
    with h24_world() as w:
        iss, rev = w.iss_rev("T1")
        ci, cr = w.anchor(iss), w.anchor(rev)
        w.feed()                                               # the sealing KEL first
        with pytest.raises(OutOfOrderError):
            w.accept(rev, cr)
        counts = h24_retry(w, w.reger.oots, rev, w.tvy.processEscrowOutOfOrders, lambda: w.accept(rev, cr),
                           OutOfOrderError)
        assert counts == [1] * 7, counts
        w.accept(iss, ci)                                      # the withheld issuance
        w.tvy.processEscrowOutOfOrders()
        h24_drained(w, w.reger.oots, rev, w.tvy.processEscrowOutOfOrders)


def test_h24_t2_taes_pending_kel_stays_one_row_then_drains():
    with h24_world() as w:
        iss, rev = w.iss_rev("T2")
        ci = w.anchor(iss)
        w.feed()
        w.accept(iss, ci)
        assert w.accepted(iss) == [iss.said]
        cr = w.anchor(rev)                                     # the correct couple; its interaction withheld
        with pytest.raises(MissingAnchorError):
            w.accept(rev, cr)
        counts = h24_retry(w, w.reger.taes, rev, w.tvy.processEscrowAnchorless, lambda: w.accept(rev, cr),
                           MissingAnchorError)
        assert counts == [1] * 7, counts
        w.feed()
        w.tvy.processEscrowAnchorless()
        h24_drained(w, w.reger.taes, rev, w.tvy.processEscrowAnchorless)


def test_h24_t3_taes_non_sealing_couple_stays_one_row_then_drains_by_redelivery():
    with h24_world() as w:
        iss, rev = w.iss_rev("T3")
        bad = w.anchor(iss)
        w.feed()
        w.accept(iss, bad)
        assert w.accepted(iss) == [iss.said]
        with pytest.raises(MissingAnchorError):
            w.accept(rev, bad)                                 # names a real event that seals iss
        counts = h24_retry(w, w.reger.taes, rev, w.tvy.processEscrowAnchorless, lambda: w.accept(rev, bad),
                           MissingAnchorError)
        assert counts == [1] * 7, counts
        good = w.anchor(rev)
        w.feed()
        w.accept(rev, good)                                    # redelivered with the correct couple
        assert w.accepted(rev) == [rev.said]
        stored = w.reger.ancs.get(keys=dgKey(rev.pre, rev.said))
        assert (stored[0].num, stored[1].qb64) == (bad[0].sn, bad[1].qb64)   # original couple unchanged
        assert w.rows(w.reger.taes, rev) == 1
        w.tvy.processEscrowAnchorless()                        # removes the stale row
        h24_drained(w, w.reger.taes, rev, w.tvy.processEscrowAnchorless)


def test_h24_t4_taes_missing_couple_is_retained_and_redeliveries_do_not_grow_it():
    with h24_world() as w:
        iss, rev = w.iss_rev("T4")
        ci = w.anchor(iss)
        w.feed()
        w.accept(iss, ci)
        assert w.accepted(iss) == [iss.said]
        with pytest.raises(MissingAnchorError):
            w.tvy.processEvent(serder=rev)                     # no couple at all
        assert w.reger.ancs.get(keys=dgKey(rev.pre, rev.said)) is None
        counts = h24_retry(w, w.reger.taes, rev, w.tvy.processEscrowAnchorless,
                           lambda: w.tvy.processEvent(serder=rev), MissingAnchorError)
        assert counts == [1] * 7, counts                       # F-66 retention, and no growth
        assert w.reger.ancs.get(keys=dgKey(rev.pre, rev.said)) is None


if __name__ == "__main__":
    #test_tever_escrow()
    #test_tevery_process_escrow()
    pass
