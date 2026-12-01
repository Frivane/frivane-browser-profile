//! Measured opera populations; no version or OS projection.
use super::*;
mod v100;
mod v101;
mod v102;
mod v103;
mod v104;
mod v105;
mod v106;
mod v107;
mod v108;
mod v109;
mod v110;
mod v111;
mod v112;
mod v113;
mod v114;
mod v115;
mod v116;
mod v117;
mod v118;
mod v119;
mod v120;
mod v121;
mod v122;
mod v123;
mod v124;
mod v125;
mod v126;
mod v127;
mod v128;
mod v129;
mod v130;
mod v131;
mod v132;
mod v133;
mod v134;
mod v135;
mod v136;
mod v137;
mod v138;
mod v139;
mod v140;
mod v141;
mod v57;
mod v58;
mod v60;
mod v62;
mod v63;
mod v64;
mod v65;
mod v66;
mod v67;
mod v68;
mod v69;
mod v70;
mod v71;
mod v72;
mod v73;
mod v74;
mod v75;
mod v76;
mod v77;
mod v78;
mod v79;
mod v80;
mod v81;
mod v82;
mod v83;
mod v84;
mod v85;
mod v86;
mod v87;
mod v88;
mod v89;
mod v90;
mod v91;
mod v92;
mod v93;
mod v94;
mod v95;
mod v96;
mod v97;
mod v98;
mod v99;

const LOADERS: &[fn() -> Vec<Profile>] = &[
    v57::profiles,
    v58::profiles,
    v60::profiles,
    v62::profiles,
    v63::profiles,
    v64::profiles,
    v65::profiles,
    v66::profiles,
    v67::profiles,
    v68::profiles,
    v69::profiles,
    v70::profiles,
    v71::profiles,
    v72::profiles,
    v73::profiles,
    v74::profiles,
    v75::profiles,
    v76::profiles,
    v77::profiles,
    v78::profiles,
    v79::profiles,
    v80::profiles,
    v81::profiles,
    v82::profiles,
    v83::profiles,
    v84::profiles,
    v85::profiles,
    v86::profiles,
    v87::profiles,
    v88::profiles,
    v89::profiles,
    v90::profiles,
    v91::profiles,
    v92::profiles,
    v93::profiles,
    v94::profiles,
    v95::profiles,
    v96::profiles,
    v97::profiles,
    v98::profiles,
    v99::profiles,
    v100::profiles,
    v101::profiles,
    v102::profiles,
    v103::profiles,
    v104::profiles,
    v105::profiles,
    v106::profiles,
    v107::profiles,
    v108::profiles,
    v109::profiles,
    v110::profiles,
    v111::profiles,
    v112::profiles,
    v113::profiles,
    v114::profiles,
    v115::profiles,
    v116::profiles,
    v117::profiles,
    v118::profiles,
    v119::profiles,
    v120::profiles,
    v121::profiles,
    v122::profiles,
    v123::profiles,
    v124::profiles,
    v125::profiles,
    v126::profiles,
    v127::profiles,
    v128::profiles,
    v129::profiles,
    v130::profiles,
    v131::profiles,
    v132::profiles,
    v133::profiles,
    v134::profiles,
    v135::profiles,
    v136::profiles,
    v137::profiles,
    v138::profiles,
    v139::profiles,
    v140::profiles,
    v141::profiles,
];

pub(super) fn profiles() -> Vec<Profile> {
    LOADERS.iter().flat_map(|load| load()).collect()
}
