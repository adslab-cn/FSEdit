package fceds.FCEDS;

import basic.FAME.FAMEAttrSecretKey;
import basic.PairingUtils;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import fceds.tabs.TABSSecretKey;

import java.io.IOException;
import java.io.Serializable;
import java.util.Map;

@NoArgsConstructor
@AllArgsConstructor
@Setter
@Getter
public class AUAttrSecretKey  implements Serializable {
    private TABSSecretKey ABS_AskaID_SAU;
    private FAMEAttrSecretKey ABE_AskaID_SAU;

    public void getLen(Map<String, Long> detailSize){
        try {
            long len =PairingUtils.SerCipherParameter(ABE_AskaID_SAU).length;
            long len1 =PairingUtils.SerCipherParameter(ABS_AskaID_SAU).length;
            detailSize.put("sanKeySize_ABE",len);
            detailSize.put("sanKeySize_TABS",len1);
            detailSize.put("sanKeySize",len+len1);
        } catch (IOException e) {
            e.printStackTrace();
        }

    }
}
