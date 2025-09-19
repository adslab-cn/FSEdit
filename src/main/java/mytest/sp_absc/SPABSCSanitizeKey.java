package mytest.sp_absc;

import basic.FAME.FAMEAttrSecretKey;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.Setter;
import mytest.sp_absc.PABS.PABSAtrrKey;

import java.io.Serializable;

@Getter
@Setter
@AllArgsConstructor
public class SPABSCSanitizeKey implements Serializable {
    FAMEAttrSecretKey ask;
    PABSAtrrKey attrKey;
}
