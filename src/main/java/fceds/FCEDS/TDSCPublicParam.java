package fceds.FCEDS;

import basic.EQS.EQSPublicParam;
import basic.FAME.FAMEPublicKey;
import it.unisa.dia.gas.jpbc.Element;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.TABSPublicParam;
import fceds.tabs.automorphicSignature.AUTPublicKey;

import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class TDSCPublicParam {
//    private Field H1;//abs的G2
//    private Field H2;//abE的G2
    transient private Element g;
    private Element w;
    transient private Element h;
    private Element T1;
    private Element T2;
    private Element ha1;
    private Element ha2;
    private Element gd4;
    private AUTPublicKey pk_aut;
    private EQSPublicParam eqsPublicParam;
    private TABSPublicParam tabsPublicParam;
    private FAMEPublicKey famePublicKey;
    private Integer L;

    public void getLen(Map<String, Long> detailSize){
        long len = w.toBytes().length+T1.toBytes().length+T2.toBytes().length
                +ha1.toBytes().length+ha2.toBytes().length+gd4.toBytes().length;
//        len+=eqsPublicParam.getLen1();
        len+=famePublicKey.getLen();
        long len1 =tabsPublicParam.getLen();
        detailSize.put("pubKeySize_ABE",len);
        detailSize.put("pubKeySize_TABS",len1);
        detailSize.put("pubKeySize",len+len1);

    }
}
