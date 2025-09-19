package mytest.sp_absc;

import basic.EQS.EQSPublicParam;
import basic.FAME.FAMEPublicMasterKey;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.AllArgsConstructor;
import lombok.Getter;
import mytest.sp_absc.PABS.PABSPublicParam;

@Getter
@AllArgsConstructor
public class SPABSCPublicParam {
    Pairing pairing;
    Integer L;
    Element g;
    Element h;
    FAMEPublicMasterKey apk;
    PABSPublicParam spk;
    EQSPublicParam eqsPublicParam;
}
