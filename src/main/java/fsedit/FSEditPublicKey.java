package fsedit;

import fsedit.aeq.AEQPublicKey;
import fsedit.pes.PESPublicKey;
import it.unisa.dia.gas.jpbc.Element;
import it.unisa.dia.gas.jpbc.Pairing;
import lombok.AllArgsConstructor;
import lombok.Getter;

import java.util.Map;

@Getter
@AllArgsConstructor
public class FSEditPublicKey {
    transient Pairing pairing;
    transient String[] U;
    int[] param;
    int L;
    transient Element g;
    transient Element h;
    PESPublicKey pk;//PES
    AEQPublicKey spk;//AEQ

    public void getLen(Map<String, Long> detailSize){
        long len = spk.getLen();
        long len1 = pk.getLen();
        detailSize.put("pubKeySize_EQS",len);
        detailSize.put("pubKeySize_PES",len1);
        detailSize.put("pubKeySize",len+len1);
    }
}
