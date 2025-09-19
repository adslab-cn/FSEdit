package fsedit;

import fsedit.aeq.AEQSignKey;
import fsedit.pes.PESAttributeKey;
import lombok.AllArgsConstructor;
import lombok.Getter;

import java.io.Serializable;
import java.util.Map;

@AllArgsConstructor
@Getter
public class FSEditSignKey implements Serializable {
    PESAttributeKey akr;
    AEQSignKey rkr;
    public void getLen(Map<String, Long> detailSize){
        akr.getLen(detailSize);
        long len = detailSize.get("KeySize");
        long len1 = rkr.getLen();
        detailSize.put("encryptKeySize_PES",len);
        detailSize.put("encryptKeySize_EQS",len1);
        detailSize.put("encryptKeySize",len+len1);
    }
}
